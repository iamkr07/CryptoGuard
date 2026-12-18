import copy
import unittest
import subprocess
import sys
from tempfile import TemporaryDirectory
from pathlib import Path

try:
    from .audit_engine import aggregate_findings, audit_code
    from .project_scanner import format_project_report, scan_project
    from .scanner import scan_code
except ImportError:
    from audit_engine import aggregate_findings, audit_code
    from project_scanner import format_project_report, scan_project
    from scanner import scan_code


class AuditEngineTests(unittest.TestCase):
    def test_traditional_findings_are_normalized_and_redacted(self):
        result = audit_code(
            'password = "sensitive-password-value"\n',
            file_path="src/auth.py",
        )

        self.assertEqual(result["status"], "analyzed")
        self.assertEqual(len(result["legacy_findings"]), 1)
        finding = result["findings"][0]
        self.assertEqual(finding["rule_id"], "CG001")
        self.assertEqual(finding["file_path"], "src/auth.py")
        self.assertEqual(finding["finding_type"], "issue")
        self.assertIn("<redacted>", finding["evidence"])
        self.assertNotIn("sensitive-password-value", repr(finding))

    def test_mlkem_recognition_is_not_duplicated_with_operation_analysis(self):
        result = audit_code(
            "import mlkem\n"
            'pair = mlkem.keygen(parameter_set="ML-KEM-768")\n'
        )
        recognition = [
            item for item in result["findings"]
            if item["rule_id"] == "MLKEM001"
        ]

        self.assertEqual(len(recognition), 1)
        self.assertEqual(recognition[0]["finding_type"], "informational")
        self.assertEqual(recognition[0]["parameter_set"], "ML-KEM-768")
        operation = result["analyses"]["operations"]["keygen"][0]
        self.assertEqual(operation["parameter_set"], "ML-KEM-768")
        self.assertEqual(operation["parameter_set_status"], "resolved")
        self.assertEqual(operation["fips203_assessment"], "not_assessed")
        self.assertIn("F203-KG-001", operation["requirement_ids"])

    def test_dynamic_parameter_set_remains_unknown(self):
        result = audit_code(
            "import mlkem\n"
            "pair = mlkem.keygen(parameter_set=configured_set)\n"
        )
        operation = result["analyses"]["operations"]["keygen"][0]

        self.assertIsNone(operation["parameter_set"])
        self.assertEqual(operation["parameter_set_status"], "unknown")
        self.assertIsNone(next(
            item for item in result["findings"]
            if item["rule_id"] == "MLKEM001"
        )["parameter_set"])

    def test_randomness_records_preserve_cg008_deduplication(self):
        result = audit_code(
            "import mlkem\n"
            "import random as rng\n"
            "ciphertext, shared_secret = mlkem.encaps(\n"
            "    public_key, m=rng.getrandbits(256)\n"
            ")\n"
        )
        analysis = result["analyses"]["randomness"][0]

        self.assertEqual(analysis["rule_id"], "CG008")
        self.assertTrue(analysis["existing_cg008_reused"])
        self.assertFalse(analysis["report_as_new_finding"])
        self.assertEqual(
            sum(item["rule_id"] == "CG008" for item in result["findings"]),
            1,
        )
        cg008 = next(
            item for item in result["findings"]
            if item["rule_id"] == "CG008"
        )
        self.assertIn("F203-RNG-001", cg008["fips203_requirement_ids"])

    def test_hash_xof_output_lengths_and_fips_references_are_preserved(self):
        result = audit_code(
            "import hashlib\n"
            "def kpke_encrypt(seed):\n"
            "    return hashlib.shake_128(seed).digest(64)\n"
        )
        analysis = result["analyses"]["hash_xof"][0]

        self.assertEqual(analysis["algorithm"], "SHAKE128")
        self.assertEqual(analysis["output_lengths"][0]["value"], 64)
        self.assertEqual(analysis["output_lengths"][0]["status"], "literal")
        self.assertIn("F203-HASH-001", analysis["requirement_ids"])
        finding = next(
            item for item in result["findings"]
            if item["category"] == "hash_xof"
        )
        self.assertTrue(finding["fips203_references"])
        self.assertEqual(finding["assessment_status"], "not_assessed")

    def test_unexposed_randomness_is_explicitly_unassessed(self):
        result = audit_code(
            "import mlkem\n"
            'pair = mlkem.keygen(parameter_set="ML-KEM-512")\n'
        )
        randomness = [
            item for item in result["findings"]
            if item["category"] == "randomness"
        ]

        self.assertEqual(len(randomness), 1)
        self.assertEqual(randomness[0]["finding_type"], "unassessed")
        self.assertEqual(randomness[0]["assessment_status"], "not_assessed")

    def test_aggregation_merges_exact_duplicates_and_keeps_strongest_severity(self):
        base = {
            "rule_id": "CG008",
            "title": "Insecure random source",
            "severity": "LOW",
            "line": 8,
            "column": 4,
            "evidence": "random.getrandbits(64)",
            "requirement_ids": ["F203-RNG-001"],
        }
        stronger = {
            **base,
            "severity": "HIGH",
            "fips203_references": ["FIPS 203, Section 4.3"],
        }

        findings = aggregate_findings([base, stronger])

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, "HIGH")
        self.assertEqual(
            findings[0].fips203_requirement_ids,
            ("F203-RNG-001",),
        )
        self.assertEqual(
            findings[0].fips203_references,
            ("FIPS 203, Section 4.3",),
        )
        self.assertEqual(
            aggregate_findings([base, stronger]),
            aggregate_findings([stronger, base]),
        )

    def test_aggregation_keeps_distinct_locations_and_evidence(self):
        first = {
            "rule_id": "CG002",
            "title": "AES issue",
            "severity": "HIGH",
            "line": 3,
            "evidence": "AES.new(key, MODE_ECB)",
        }
        second = {
            **first,
            "line": 4,
        }
        third = {
            **first,
            "evidence": "AES.new(other_key, MODE_ECB)",
        }

        self.assertEqual(len(aggregate_findings([first, second, third])), 3)

    def test_same_rule_and_evidence_with_different_titles_stays_distinct(self):
        first = {
            "rule_id": "CG002",
            "title": "AES-CBC review",
            "severity": "MEDIUM",
            "line": 8,
            "evidence": "AES.new(key, MODE_CBC)",
        }
        second = {
            **first,
            "title": "Potential IV issue",
        }

        self.assertEqual(len(aggregate_findings([first, second])), 2)

    def test_findings_without_evidence_are_not_arbitrarily_merged(self):
        record = {
            "rule_id": "CG002",
            "title": "AES issue",
            "severity": "HIGH",
            "line": 3,
        }

        self.assertEqual(len(aggregate_findings([record, dict(record)])), 2)

    def test_incomplete_findings_are_preserved(self):
        findings = aggregate_findings([
            {
                "rule_id": "CG002",
                "title": "Missing evidence",
                "line": 4,
            },
            {
                "rule_id": "CG002",
                "title": "Missing location",
                "evidence": "AES.new(key, MODE_CBC)",
            },
        ])

        self.assertEqual(len(findings), 2)
        self.assertEqual(
            {(item.line, item.evidence) for item in findings},
            {
                (4, None),
                (None, "AES.new(key, MODE_CBC)"),
            },
        )

    def test_evidence_sources_and_conflicting_assessments_stay_distinct(self):
        base = {
            "rule_id": "CG008",
            "severity": "HIGH",
            "line": 6,
            "evidence": "random.random()",
            "assessment_status": "not_assessed",
            "confidence": 0.7,
        }

        findings = aggregate_findings([
            {**base, "evidence_source": "static"},
            {**base, "evidence_source": "runtime"},
            {**base, "evidence_source": "static", "confidence": 0.9},
        ])

        self.assertEqual(len(findings), 3)
        self.assertEqual(
            {item.evidence_source for item in findings},
            {"static", "runtime"},
        )
        self.assertEqual(
            {item.confidence for item in findings},
            {0.7, 0.9},
        )
        self.assertTrue(all(
            item.assessment_status == "not_assessed"
            and item.line == 6
            for item in findings
        ))

    def test_kpke_and_polynomial_operation_records_are_integrated(self):
        result = audit_code(
            "import mlkem.k_pke as pke\n"
            "import mlkem.polynomial as poly\n"
            "encrypted = pke.encrypt(message, public_key, coins)\n"
            "transformed = poly.ntt(coefficients)\n"
        )

        self.assertEqual(len(result["analyses"]["operations"]["kpke"]), 1)
        self.assertEqual(
            len(result["analyses"]["operations"]["polynomial"]),
            1,
        )
        self.assertTrue(any(
            "F203-KPKE-002" in finding["fips203_requirement_ids"]
            for finding in result["findings"]
        ))

    def test_malformed_source_matches_legacy_syntax_error_behavior(self):
        result = audit_code("def broken(:\n")

        self.assertEqual(result["status"], "syntax_error")
        self.assertEqual(len(result["findings"]), 1)
        self.assertEqual(result["findings"][0]["rule_id"], "CG000")
        self.assertEqual(result["analyses"]["hash_xof"], [])

    def test_empty_source_returns_consistent_empty_results(self):
        result = audit_code("")

        self.assertEqual(result["status"], "analyzed")
        self.assertEqual(result["findings"], [])
        self.assertEqual(result["legacy_findings"], [])
        self.assertEqual(result["analyses"]["mlkem_recognition"], [])

    def test_legacy_and_normalized_results_preserve_same_scanner_detections(self):
        source = (
            'password = "compatibility-secret"\n'
            "from Crypto.Cipher import AES\n"
            "cipher = AES.new(key, AES.MODE_ECB)\n"
        )
        raw_findings = scan_code(source)
        raw_snapshot = copy.deepcopy(raw_findings)

        result = audit_code(source)

        self.assertEqual(result["legacy_findings"], raw_findings)
        self.assertEqual(raw_findings, raw_snapshot)
        for raw in raw_findings:
            normalized = [
                finding for finding in result["findings"]
                if (
                    finding["rule_id"] == raw.get("rule_id")
                    and finding["line"] == raw.get("line")
                    and finding["severity"] == raw.get("severity")
                )
            ]
            self.assertTrue(normalized, raw)

    def test_project_report_is_deterministic_and_does_not_expose_secrets(self):
        with TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            (root / "app.py").write_text(
                'password = "report-secret-value"\n',
                encoding="utf-8",
            )
            (root / "src").mkdir()
            (root / "src" / "kem.py").write_text(
                "import mlkem\n"
                'pair = mlkem.keygen(parameter_set="ML-KEM-512")\n',
                encoding="utf-8",
            )
            (root / ".venv").mkdir()
            (root / ".venv" / "ignored.py").write_text(
                'password = "excluded-secret-value"\n',
                encoding="utf-8",
            )

            first = scan_project(root)
            second = scan_project(root)
            report = format_project_report(first)

        self.assertEqual(first["files_scanned"], 2)
        self.assertEqual(
            [item["file"] for item in first["results"]],
            ["app.py", "src/kem.py"],
        )
        self.assertTrue(all(
            finding["file_path"] in {"app.py", "src/kem.py"}
            for finding in first["audit_findings"]
        ))
        self.assertEqual(report, format_project_report(second))
        self.assertIn("Findings by file", report)
        self.assertIn("FIPS 203 traceability", report)
        self.assertIn("Explicitly unassessed records", report)
        self.assertIn("Recognized ML-KEM KeyGen API usage", report)
        self.assertNotIn("report-secret-value", report)
        self.assertNotIn("excluded-secret-value", report)
        self.assertIn("not proof of security", report)

    def test_both_project_scanner_cli_import_modes_are_compatible(self):
        repository_root = Path(__file__).resolve().parents[1]
        script_path = Path(__file__).resolve().with_name("project_scanner.py")
        commands = (
            [sys.executable, "-m", "engine.project_scanner", "--help"],
            [sys.executable, str(script_path), "--help"],
        )

        for command in commands:
            with self.subTest(command=command):
                result = subprocess.run(
                    command,
                    cwd=repository_root,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Recursively scan a Python project", result.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
