import copy
import unittest

try:
    from .remediation import recommend_finding
except ImportError:
    from remediation import recommend_finding


class RemediationTests(unittest.TestCase):
    def test_ecb_receives_specific_migration_explanation_without_guessing_api(self):
        finding = {
            "rule_id": "CG002",
            "title": "Insecure AES-ECB mode detected",
            "severity": "HIGH",
            "evidence": None,
            "fips203_requirement_ids": [],
        }

        result = recommend_finding(finding)

        self.assertEqual(result["status"], "supported")
        self.assertEqual(result["applicability"], "context_dependent")
        self.assertIsNone(result["template"])
        self.assertIn("identical blocks", result["explanation"]["risk"])
        self.assertIn("existing ciphertext", result["recommendation"])
        self.assertEqual(finding["severity"], "HIGH")

    def test_gcm_template_requires_recognized_pycryptodome_context(self):
        finding = {
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "evidence": "PyCryptodome AES-GCM configuration",
        }
        unrelated = {
            **finding,
            "evidence": "unknown crypto backend",
        }

        self.assertIsNotNone(recommend_finding(finding)["template"])
        self.assertIsNone(recommend_finding(unrelated)["template"])

    def test_api_misuse_gets_operation_specific_recommendation(self):
        result = recommend_finding({
            "rule_id": "CG016",
            "title": "AES-GCM decryption without a MAC tag",
            "severity": "HIGH",
        })

        self.assertIn("decrypt_and_verify", result["recommendation"])
        self.assertIn("verification fails", result["recommendation"])

    def test_cbc_and_gcm_recommendations_have_distinct_failure_context(self):
        cbc = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-CBC security configuration review",
        })
        gcm = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
        })

        self.assertIn("unpredictable IV", cbc["explanation"]["risk"])
        self.assertIn("nonce uniqueness", gcm["explanation"]["risk"])
        self.assertIn("before decryption", cbc["recommendation"])
        self.assertIn("authentication-tag verification", gcm["recommendation"])

    def test_fips_traceability_does_not_claim_approved_randomness(self):
        result = recommend_finding({
            "rule_id": "CG008",
            "title": "Insecure random source",
            "fips203_requirement_ids": ["F203-RNG-001"],
            "severity": "HIGH",
        })

        self.assertIsNone(result["template"])
        self.assertIn("does not establish an approved RBG", result["recommendation"])
        self.assertEqual(result["recommendation_confidence"], "high")

    def test_secret_values_are_not_copied_into_recommendations_or_templates(self):
        finding = {
            "rule_id": "CG009",
            "title": "Hardcoded AES cryptographic key",
            "evidence": "key = <redacted>",
            "severity": "HIGH",
        }
        before = copy.deepcopy(finding)

        result = recommend_finding(finding)

        self.assertEqual(finding, before)
        self.assertNotIn("<redacted>", repr(result))
        self.assertNotIn("key = ", repr(result))
        self.assertIsNone(result["template"])

    def test_severity_and_recommendation_confidence_remain_separate(self):
        result = recommend_finding({
            "rule_id": "CG015",
            "title": "Unsafe RSA padding",
            "severity": "CRITICAL",
        })

        self.assertEqual(result["recommendation_confidence"], "medium")
        self.assertNotIn("severity", result)

    def test_unknown_rules_and_incomplete_findings_require_manual_review(self):
        unknown = recommend_finding({"title": "Opaque finding"})
        incomplete = recommend_finding({"rule_id": "CG002", "title": "AES review"})

        self.assertEqual(unknown["status"], "unsupported")
        self.assertEqual(incomplete["status"], "manual_review")
        with self.assertRaises(TypeError):
            recommend_finding(None)

    def test_mlkem_advice_preserves_requirement_identifiers_on_finding(self):
        finding = {
            "rule_id": "MLKEM001",
            "title": "Recognized ML-KEM API usage",
            "fips203_requirement_ids": ["F203-KG-001"],
            "assessment_status": "not_assessed",
        }
        before = copy.deepcopy(finding)

        advice = recommend_finding(finding)

        self.assertEqual(finding, before)
        self.assertEqual(advice["status"], "manual_review")
        self.assertIn("does not establish FIPS compliance", " ".join(advice["limitations"]))

    def test_fips_operation_mapping_gets_manual_review_not_a_code_fix(self):
        finding = {
            "rule_id": None,
            "title": "ML-KEM operation analysis: KeyGen",
            "operation": "KeyGen",
            "parameter_set": "ML-KEM-768",
            "category": "keygen",
            "assessment_status": "not_assessed",
            "fips203_requirement_ids": ["F203-KG-001", "F203-RNG-001"],
            "fips203_references": ["FIPS 203, Section 7.1"],
        }

        advice = recommend_finding(finding)

        self.assertEqual(advice["status"], "manual_review")
        self.assertIsNone(advice["template"])
        self.assertIn("KeyGen for ML-KEM-768", advice["explanation"]["cryptographic_context"])
        self.assertEqual(finding["fips203_requirement_ids"], ["F203-KG-001", "F203-RNG-001"])

    def test_randomness_template_is_complete_and_explicit_about_applicability(self):
        advice = recommend_finding({
            "rule_id": "CG008",
            "title": "Insecure random source",
            "fips203_requirement_ids": [],
        })

        self.assertIn("import secrets", advice["template"]["code"])
        self.assertTrue(advice["template"]["assumptions"])
        compile(advice["template"]["code"], "<remediation-template>", "exec")

    def test_library_specific_template_is_valid_python_without_execution(self):
        advice = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "evidence": "PyCryptodome AES-GCM configuration",
        })

        self.assertIsNotNone(advice["template"])
        compile(advice["template"]["code"], "<remediation-template>", "exec")

    def test_redacts_sensitive_title_and_recommendation_input(self):
        advice = recommend_finding({
            "rule_id": "CG009",
            "title": "key = 'super-secret-value-that-must-not-leak'",
            "remediation": "Replace the key = 'super-secret-value-that-must-not-leak'.",
        })

        self.assertNotIn("super-secret-value-that-must-not-leak", repr(advice))


if __name__ == "__main__":
    unittest.main(verbosity=2)
