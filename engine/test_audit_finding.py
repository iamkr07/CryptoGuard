import copy
import unittest

try:
    from .audit_finding import (
        AuditFinding,
        normalize_finding,
        normalize_findings,
        redact_sensitive_text,
    )
    from .mlkem_operation_analysis import analyze_mlkem_keygen
    from .scanner import format_report, scan_code
except ImportError:
    from audit_finding import (
        AuditFinding,
        normalize_finding,
        normalize_findings,
        redact_sensitive_text,
    )
    from mlkem_operation_analysis import analyze_mlkem_keygen
    from scanner import format_report, scan_code


class AuditFindingTests(unittest.TestCase):
    def test_normalizes_traditional_finding_and_redacts_password(self):
        raw = scan_code('password = "actual-secret-value"\n')[0]
        normalized = normalize_finding({
            **raw,
            "file": "src/auth.py",
        })

        self.assertEqual(normalized.rule_id, "CG001")
        self.assertEqual(normalized.title, "Potential hardcoded password")
        self.assertEqual(normalized.severity, "HIGH")
        self.assertEqual(normalized.file_path, "src/auth.py")
        self.assertEqual(normalized.line, 1)
        self.assertEqual(normalized.finding_type, "issue")
        self.assertIn("<redacted>", normalized.evidence)
        self.assertNotIn("actual-secret-value", normalized.evidence)
        self.assertIsNone(normalized.assessment_status)

    def test_normalizes_mlkem_recognition_as_informational(self):
        normalized = normalize_finding({
            "rule_id": "MLKEM001",
            "issue": "Recognized ML-KEM KeyGen API usage",
            "severity": "INFO",
            "category": "post-quantum-cryptography",
            "file": "src/kem.py",
            "line": 8,
            "column": 4,
            "api": "mlkem.keygen",
            "operation": "KeyGen",
            "parameter_set": "ML-KEM-768",
            "status": "recognized_api_usage",
            "fips203_assessment": "not_assessed",
        })

        self.assertEqual(normalized.finding_type, "informational")
        self.assertEqual(normalized.api, "mlkem.keygen")
        self.assertEqual(normalized.operation, "KeyGen")
        self.assertEqual(normalized.parameter_set, "ML-KEM-768")
        self.assertEqual(normalized.assessment_status, "not_assessed")
        self.assertEqual(normalized.review_status, "recognized_api_usage")
        self.assertEqual(normalized.file_path, "src/kem.py")
        self.assertEqual((normalized.line, normalized.column), (8, 4))

    def test_preserves_fips_ids_references_and_assessment_status(self):
        normalized = normalize_finding({
            "category": "hash_xof",
            "operation_context": "K-PKE.Encrypt",
            "line": 12,
            "requirement_ids": ["F203-HASH-001", "F203-SAMPLE-001"],
            "fips203_references": (
                "FIPS 203, Section 4.1",
                "FIPS 203, Section 4.2",
            ),
            "fips203_length_note": "FIPS 203 output length note",
            "fips203_assessment": "not_assessed",
        })

        self.assertEqual(
            normalized.fips203_requirement_ids,
            ("F203-HASH-001", "F203-SAMPLE-001"),
        )
        self.assertEqual(
            normalized.fips203_references,
            (
                "FIPS 203, Section 4.1",
                "FIPS 203, Section 4.2",
                "FIPS 203 output length note",
            ),
        )
        self.assertEqual(normalized.assessment_status, "not_assessed")
        self.assertEqual(normalized.finding_type, "observation")
        self.assertEqual(normalized.operation, "K-PKE.Encrypt")

    def test_normalizes_standalone_mlkem_operation_record(self):
        raw = analyze_mlkem_keygen(
            'import mlkem\n'
            'mlkem.keygen(parameter_set="ML-KEM-512")\n'
        )[0]
        normalized = normalize_finding({
            **raw,
            "file_path": "src/kem.py",
        })

        self.assertEqual(normalized.finding_type, "observation")
        self.assertEqual(normalized.operation, "ML-KEM.KeyGen")
        self.assertEqual(normalized.api, "mlkem.keygen")
        self.assertEqual(normalized.parameter_set, "ML-KEM-512")
        self.assertIn("F203-KG-001", normalized.fips203_requirement_ids)
        self.assertEqual(normalized.assessment_status, "not_assessed")
        self.assertEqual(normalized.file_path, "src/kem.py")

    def test_explicitly_unassessed_record_is_distinguished(self):
        normalized = normalize_finding({
            "category": "randomness",
            "status": "randomness_not_exposed_by_callsite",
            "fips203_assessment": "not_assessed",
        })

        self.assertEqual(normalized.finding_type, "unassessed")
        self.assertEqual(normalized.assessment_status, "not_assessed")

    def test_missing_and_invalid_optional_fields_are_safe(self):
        normalized = normalize_finding({
            "rule_id": [],
            "severity": 5,
            "line": "unknown",
            "column": True,
            "requirement_ids": "not-a-list",
            "confidence": [],
        })

        self.assertEqual(normalized, AuditFinding())
        self.assertEqual(normalized.to_dict()["fips203_requirement_ids"], [])
        self.assertIsNone(normalized.to_dict()["assessment_status"])

    def test_sensitive_assignments_are_redacted_from_all_text_fields(self):
        normalized = normalize_finding({
            "issue": "Key review",
            "evidence": (
                'seed=b"private-seed", api_key="token-value", '
                'key="aes-key-value"'
            ),
            "description": 'password: "login-secret"',
            "recommendation": 'Never log secret="shared-secret-value".',
        })

        for text in (
            normalized.evidence,
            normalized.description,
            normalized.remediation,
        ):
            for sensitive_value in (
                "private-seed",
                "token-value",
                "aes-key-value",
                "login-secret",
                "shared-secret-value",
            ):
                with self.subTest(value=sensitive_value):
                    self.assertNotIn(sensitive_value, text)
            self.assertIn("<redacted>", text)

    def test_redaction_covers_multiline_and_serialized_secret_formats(self):
        samples = (
            'password = "quoted-secret-value"',
            "API_TOKEN=ghp_abcd1234567890tokenvalue",
            "password: hunter2",
            'private_key = """line one secret material\nline two secret material"""',
            '{"api_key": "serialized-api-secret"}',
            "token: |-\n  serialized-line-one\n  serialized-line-two\nnext: safe",
            'private_key = bytes.fromhex("deadbeefcafebabedeadbeef")',
            "key=deadbeefcafebabedeadbeef",
            "-----BEGIN PRIVATE KEY-----\nprivate-key-payload\n"
            "-----END PRIVATE KEY-----",
        )
        secrets = (
            "quoted-secret-value",
            "ghp_abcd1234567890tokenvalue",
            "hunter2",
            "line one secret material",
            "serialized-api-secret",
            "serialized-line-one",
            "deadbeefcafebabedeadbeef",
            "deadbeefcafebabedeadbeef",
            "private-key-payload",
        )

        for sample, secret in zip(samples, secrets):
            with self.subTest(secret=secret):
                redacted = redact_sensitive_text(sample)
                self.assertIn("<redacted>", redacted)
                self.assertNotIn(secret, redacted)

        self.assertIn(
            "next: safe",
            redact_sensitive_text(samples[5]),
        )
        self.assertEqual(
            redact_sensitive_text("value comes from token_value"),
            "value comes from token_value",
        )
        self.assertEqual(
            redact_sensitive_text("mode = AES.MODE_GCM"),
            "mode = AES.MODE_GCM",
        )
        self.assertEqual(
            redact_sensitive_text("key = AES.MODE_GCM"),
            "key = AES.MODE_GCM",
        )

    def test_normalization_redacts_all_user_facing_text_without_mutation(self):
        record = {
            "issue": 'password="issue-secret"',
            "description": "API_TOKEN=description-secret-value",
            "evidence": "secret=supersecret",
            "explanation": 'private_key: "explanation-secret"',
            "remediation": "Never print token=remediation-secret-value",
        }
        original = copy.deepcopy(record)

        normalized = normalize_finding(record)

        for text in (
            normalized.title,
            normalized.description,
            normalized.evidence,
            normalized.explanation,
            normalized.remediation,
        ):
            for secret in (
                "issue-secret",
                "description-secret-value",
                "supersecret",
                "explanation-secret",
                "remediation-secret-value",
            ):
                self.assertNotIn(secret, text)
            self.assertIn("<redacted>", text)
        self.assertEqual(record, original)

    def test_legacy_report_redacts_without_mutating_scanner_findings(self):
        finding = {
            "rule_id": "CG001",
            "issue": "Potential hardcoded password",
            "severity": "HIGH",
            "line": 2,
            "evidence": 'password = "report-only-secret"',
            "recommendation": "Rotate token=report-token-value",
            "review_points": ["private_key=private-key-value"],
        }
        original = copy.deepcopy(finding)

        report = format_report([finding])

        self.assertNotIn("report-only-secret", report)
        self.assertNotIn("report-token-value", report)
        self.assertNotIn("private-key-value", report)
        self.assertIn("<redacted>", report)
        self.assertEqual(finding, original)

    def test_adapter_preserves_input_order_and_cardinality(self):
        raw = {
            "rule_id": "CG002",
            "issue": "Insecure AES-ECB mode detected",
            "severity": "HIGH",
            "line": 4,
        }
        records = [raw, dict(raw)]
        normalized = normalize_findings(records)

        self.assertEqual(len(normalized), len(records))
        self.assertEqual(normalized[0], normalized[1])
        self.assertEqual(raw, records[0])

    def test_rejects_non_mapping_inputs_explicitly(self):
        for invalid in (None, "finding", 3, []):
            with self.subTest(value=invalid):
                with self.assertRaises(TypeError):
                    normalize_finding(invalid)

        with self.assertRaises(TypeError):
            normalize_findings({"rule_id": "CG001"})
        with self.assertRaises(TypeError):
            normalize_findings([{"rule_id": "CG001"}, None])

    def test_to_dict_returns_independent_json_friendly_values(self):
        normalized = normalize_finding({
            "rule_id": "MLKEM001",
            "requirement_ids": ["F203-KG-001"],
        })
        data = normalized.to_dict()
        data["fips203_requirement_ids"].append("MUTATED")

        self.assertEqual(
            normalized.fips203_requirement_ids,
            ("F203-KG-001",),
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
