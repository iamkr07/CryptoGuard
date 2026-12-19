import tempfile
import unittest
from pathlib import Path

try:
    from .extension_bridge import build_payload
except ImportError:
    from extension_bridge import build_payload


class ExtensionBridgeTests(unittest.TestCase):
    def test_build_payload_reports_static_only_execution_and_dynamic_availability(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "fixture.py").write_text(
                'raise AssertionError("source must not be executed")\n',
                encoding="utf-8",
            )

            payload = build_payload(root)

        dynamic = payload["dynamic_analysis"]
        self.assertEqual(payload["schema_version"], 2)
        self.assertEqual(payload["files_discovered"], 1)
        self.assertEqual(payload["files_scanned"], 1)
        self.assertEqual(payload["finding_count"], 0)
        self.assertIn("No findings are not proof of security.", payload["report"])
        self.assertEqual(payload["static_analysis"]["findings"], [])
        self.assertEqual(dynamic["availability"], "unavailable")
        self.assertFalse(dynamic["backend_registered"])
        self.assertFalse(dynamic["execution_occurred"])
        self.assertEqual(dynamic["runtime_observations"], [])
        self.assertEqual(dynamic["runtime_findings"], [])
        self.assertEqual(
            dynamic["coverage"]["execution_status"],
            "not_requested",
        )
        self.assertEqual(
            dynamic["coverage"]["observation_status"],
            "not_assessed",
        )
        self.assertTrue(dynamic["unobserved_areas"])
        self.assertTrue(dynamic["unassessed_areas"])
        self.assertIn("registered", dynamic["reason"])

    def test_static_finding_metadata_and_provenance_are_preserved(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "crypto.py").write_text(
                "from Crypto.Cipher import AES\n"
                "password = \"hardcoded password\"\n"
                "cipher = AES.new(key, AES.MODE_ECB)\n",
                encoding="utf-8",
            )

            payload = build_payload(root)

        findings = payload["static_analysis"]["findings"]
        self.assertTrue(findings)
        self.assertEqual(
            payload["static_analysis"]["total_findings"],
            payload["finding_count"],
        )
        self.assertEqual(
            payload["static_analysis"]["rule_ids"],
            sorted({finding["rule_id"] for finding in findings}),
        )
        password_finding = next(
            item for item in findings
            if item.get("rule_id") == "CG001"
        )
        self.assertEqual(password_finding["evidence"], "password = <redacted>")
        self.assertEqual(password_finding["severity"], "HIGH")
        self.assertEqual(password_finding["line"], 2)
        self.assertEqual(password_finding["evidence_source"], "static")
        self.assertIn("confidence", password_finding)

        finding = next(
            item for item in findings
            if item.get("rule_id") == "CG002"
        )
        self.assertEqual(finding["evidence_source"], "static")
        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(finding["file_path"], "crypto.py")
        self.assertEqual(finding["line"], 3)
        self.assertEqual(
            finding["evidence"],
            "AES.MODE_ECB encryption mode was detected.",
        )
        self.assertEqual(finding["mode"], "ECB")
        self.assertEqual(finding["api"], "Crypto.Cipher.AES.new")
        self.assertTrue(finding["remediation"])
        self.assertIn("confidence", finding)
        self.assertIn("assessment_status", finding)
        advice = finding["remediation_advice"]
        self.assertEqual(advice["status"], "supported")
        self.assertEqual(advice["applicability"], "context_dependent")
        self.assertIn("ECB", advice["explanation"]["detected"])
        self.assertEqual(advice["proposal"]["status"], "display_only")
        self.assertFalse(advice["proposal"]["applied"])
        self.assertEqual(advice["validation"]["status"], "passed")
        self.assertFalse(payload["dynamic_analysis"]["execution_occurred"])

    def test_api_aware_gcm_advice_is_validated_and_stays_static(self):
        source = (
            "from Crypto.Cipher import AES\n"
            "cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)\n"
            "cipher.encrypt_and_digest(plaintext)\n"
            "plaintext = cipher.decrypt(ciphertext)\n"
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            source_path = root / "crypto.py"
            source_path.write_text(source, encoding="utf-8")

            payload = build_payload(root)

            self.assertEqual(source_path.read_text(encoding="utf-8"), source)

        findings = payload["static_analysis"]["findings"]
        gcm_finding = next(
            item for item in findings
            if item.get("rule_id") == "CG002" and item.get("mode") == "GCM"
        )
        self.assertEqual(gcm_finding["api"], "Crypto.Cipher.AES.new")
        self.assertEqual(gcm_finding["evidence_source"], "static")
        self.assertEqual(
            gcm_finding["remediation_advice"]["validation"]["status"],
            "passed",
        )
        self.assertIn(
            "decrypt_and_verify",
            gcm_finding["remediation_advice"]["template"]["code"],
        )
        self.assertFalse(payload["dynamic_analysis"]["execution_occurred"])

    def test_build_payload_reports_per_file_progress_without_changing_provenance(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "one.py").write_text("value = 1\n", encoding="utf-8")
            (root / "two.py").write_text("value = 2\n", encoding="utf-8")
            progress = []

            payload = build_payload(
                root,
                progress_callback=lambda completed, total: progress.append(
                    (completed, total)
                ),
            )

        self.assertEqual(progress, [(1, 2), (2, 2)])
        self.assertEqual(payload["files_scanned"], 2)
        self.assertFalse(payload["dynamic_analysis"]["execution_occurred"])

    def test_static_bridge_does_not_invent_runtime_observations(self):
        payload = _dynamic_payload_for_test()
        self.assertFalse(payload["execution_occurred"])
        self.assertEqual(payload["runtime_observations"], [])
        self.assertEqual(payload["runtime_findings"], [])
        self.assertEqual(payload["synthetic_observations"], [])

    def test_invalid_project_path_is_reported_by_scanner(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            file_path = Path(temporary_directory) / "not-a-directory"
            file_path.write_text("", encoding="utf-8")

            with self.assertRaises(NotADirectoryError):
                build_payload(file_path)


def _dynamic_payload_for_test():
    with tempfile.TemporaryDirectory() as temporary_directory:
        root = Path(temporary_directory)
        (root / "fixture.py").write_text("value = 1\n", encoding="utf-8")
        return build_payload(root)["dynamic_analysis"]


if __name__ == "__main__":
    unittest.main()
