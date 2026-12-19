import copy
import unittest

try:
    from .remediation import recommend_finding, validate_remediation
except ImportError:
    from remediation import recommend_finding, validate_remediation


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
            "mode": "GCM",
            "api": "Crypto.Cipher.AES.new",
            "evidence": "decrypt_and_verify() was not observed.",
        }
        unrelated = {
            **finding,
            "api": "unknown.crypto.AES",
        }

        advice = recommend_finding(finding)
        self.assertIsNotNone(advice["template"])
        self.assertEqual(advice["validation"]["status"], "passed")
        self.assertIsNone(recommend_finding(unrelated)["template"])
        self.assertIn(
            "verify the target API",
            recommend_finding(unrelated)["proposal"]["library_api_compatibility"],
        )

    def test_api_misuse_gets_operation_specific_recommendation(self):
        result = recommend_finding({
            "rule_id": "CG016",
            "title": "AES-GCM decryption without a MAC tag",
            "api": "Crypto.Cipher.AES.new",
            "severity": "HIGH",
        })

        self.assertIn("decrypt_and_verify", result["recommendation"])
        self.assertIn("verification fails", result["recommendation"])

    def test_cbc_and_gcm_recommendations_have_distinct_failure_context(self):
        cbc = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-CBC security configuration review",
            "mode": "CBC",
            "evidence": (
                "Verify that the IV is generated unpredictably.; "
                "Separate HMAC generation was not observed."
            ),
        })
        gcm = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "GCM",
            "evidence": (
                "Nonce generation and uniqueness need manual review.; "
                "decrypt_and_verify() was not observed."
            ),
        })

        self.assertIn("unpredictable IV", cbc["explanation"]["risk"])
        self.assertIn("nonce uniqueness", gcm["explanation"]["risk"])
        self.assertIn("before decryption", cbc["recommendation"])
        self.assertIn("tag verifies", gcm["recommendation"])

    def test_fips_traceability_does_not_claim_approved_randomness(self):
        result = recommend_finding({
            "rule_id": "CG008",
            "title": "Insecure random source",
            "fips203_requirement_ids": ["F203-RNG-001"],
            "severity": "HIGH",
        })

        self.assertIsNone(result["template"])
        self.assertIn("approved RBG", result["recommendation"])
        self.assertEqual(result["status"], "manual_review")
        self.assertEqual(result["recommendation_confidence"], "low")

        reference_only = recommend_finding({
            "rule_id": "CG008",
            "title": "Insecure random source",
            "api": "random.random",
            "fips203_references": ["FIPS 203, Section 7.1"],
        })
        self.assertIsNone(reference_only["template"])
        self.assertEqual(reference_only["status"], "manual_review")
        self.assertEqual(
            reference_only["validation"]["fips203_references"],
            ["FIPS 203, Section 7.1"],
        )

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
        self.assertIn("operation is missing", advice["explanation"]["cryptographic_context"])
        self.assertIn("does not establish FIPS compliance", " ".join(advice["limitations"]))

    def test_mlkem_operation_and_parameter_set_are_distinguished_without_fixes(self):
        recognized = recommend_finding({
            "rule_id": "MLKEM001",
            "title": "Recognized ML-KEM API usage",
            "api": "example.mlkem.KeyGen",
            "operation": "ML-KEM.KeyGen",
            "parameter_set": "ML-KEM-768",
            "fips203_requirement_ids": ["F203-KG-001"],
            "assessment_status": "not_assessed",
        })
        unsupported_set = recommend_finding({
            "rule_id": "MLKEM001",
            "title": "Recognized ML-KEM API usage",
            "api": "example.mlkem.KeyGen",
            "operation": "ML-KEM.KeyGen",
            "parameter_set": "ML-KEM-999",
            "fips203_requirement_ids": ["F203-PSET-001"],
            "assessment_status": "not_assessed",
        })

        self.assertIn("ML-KEM-768", recognized["explanation"]["cryptographic_context"])
        self.assertIn("parameter set is not recorded", unsupported_set["explanation"]["cryptographic_context"])
        self.assertIsNone(recognized["template"])
        self.assertIsNone(unsupported_set["template"])
        self.assertFalse(recognized["proposal"]["applied"])

    def test_unknown_fips_requirement_is_preserved_as_manual_review(self):
        finding = {
            "rule_id": None,
            "title": "Unclassified ML-KEM analysis",
            "operation": "Unknown operation",
            "fips203_requirement_ids": ["F203-UNKNOWN-999"],
            "fips203_references": ["FIPS 203, unknown section"],
            "assessment_status": "not_assessed",
        }

        advice = recommend_finding(finding)

        self.assertEqual(advice["status"], "manual_review")
        self.assertIsNone(advice["template"])
        self.assertEqual(
            advice["validation"]["fips203_requirement_ids"],
            ["F203-UNKNOWN-999"],
        )
        self.assertIn(
            "no operation-specific correction",
            advice["explanation"]["cryptographic_context"],
        )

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
            "api": "random.random",
            "fips203_requirement_ids": [],
        })

        self.assertIn("import secrets", advice["template"]["code"])
        self.assertTrue(advice["template"]["assumptions"])
        self.assertEqual(advice["validation"]["status"], "passed")
        compile(advice["template"]["code"], "<remediation-template>", "exec")

    def test_getrandbits_recommendation_preserves_integer_api_semantics(self):
        advice = recommend_finding({
            "rule_id": "CG008",
            "title": "Insecure random source",
            "api": "random.getrandbits",
            "fips203_requirement_ids": [],
        })

        self.assertIn("secrets.randbits(bit_count)", advice["template"]["code"])
        self.assertIn("Use secrets.randbits(k)", advice["recommendation"])
        self.assertIn("returns an int", advice["explanation"]["cryptographic_context"])
        self.assertEqual(advice["template"]["required_api_calls"], [
            "secrets.randbits",
        ])
        self.assertIn(
            "result remains an int",
            " ".join(advice["template"]["properties_preserved"]),
        )
        self.assertEqual(advice["validation"]["status"], "passed")

    def test_library_specific_template_is_valid_python_without_execution(self):
        advice = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "GCM",
            "api": "Crypto.Cipher.AES.new",
            "evidence": "decrypt_and_verify() was not observed.",
        })

        self.assertIsNotNone(advice["template"])
        compile(advice["template"]["code"], "<remediation-template>", "exec")

    def test_cryptography_aesgcm_uses_only_its_matching_template(self):
        finding = {
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "GCM",
            "api": "cryptography.hazmat.primitives.ciphers.aead.AESGCM",
            "evidence": "Tag verification needs review.",
        }
        advice = recommend_finding(finding)
        pycryptodome = recommend_finding({
            **finding,
            "api": "Crypto.Cipher.AES.new",
        })

        self.assertEqual(advice["validation"]["status"], "passed")
        self.assertIn("from cryptography.", advice["template"]["code"])
        self.assertNotIn("Crypto.Cipher", advice["template"]["code"])
        self.assertIn("from Crypto.Cipher", pycryptodome["template"]["code"])
        self.assertNotIn("cryptography.", pycryptodome["template"]["code"])

    def test_similar_rule_ids_select_different_contextual_recommendations(self):
        iv_only = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-CBC security configuration review",
            "mode": "CBC",
            "evidence": "Verify that the IV is generated unpredictably.",
        })
        auth_only = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-CBC security configuration review",
            "mode": "CBC",
            "evidence": "HMAC verification using compare_digest was not observed.",
        })
        nonce_reuse = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "GCM",
            "evidence": "The same nonce variable is used by multiple GCM encryptions.",
        })

        self.assertIn("unpredictable 16-byte IV", iv_only["recommendation"])
        self.assertNotIn("separate MAC key", iv_only["recommendation"])
        self.assertIn("authenticate both IV and ciphertext", auth_only["recommendation"])
        self.assertIn("nonce uniqueness", nonce_reuse["explanation"]["risk"])
        self.assertIsNone(nonce_reuse["template"])

    def test_conflicting_or_missing_mode_context_requires_manual_review(self):
        ambiguous = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "CBC",
            "evidence": "AES-ECB configuration also appears in this record.",
        })
        unknown = recommend_finding({
            "rule_id": "CG002",
            "title": "AES configuration review",
        })

        self.assertEqual(ambiguous["applicability"], "manual_review")
        self.assertIsNone(ambiguous["template"])
        self.assertEqual(unknown["applicability"], "manual_review")
        self.assertIsNone(unknown["template"])

    def test_api_mismatch_and_unavailable_version_are_disclosed(self):
        unknown_api = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "GCM",
            "api": "vendor.crypto.GCM",
            "evidence": "decrypt_and_verify() was not observed.",
        })
        known_api = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "GCM",
            "api": "Crypto.Cipher.AES.new",
            "evidence": "decrypt_and_verify() was not observed.",
        })
        reported_version = recommend_finding({
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "GCM",
            "api": "Crypto.Cipher.AES.new",
            "library_version": "unverified-version",
            "evidence": "decrypt_and_verify() was not observed.",
        })

        self.assertIsNone(unknown_api["template"])
        self.assertEqual(unknown_api["status"], "manual_review")
        self.assertIn("API identity is explicit", " ".join(unknown_api["limitations"]))
        self.assertIn("package version is not available", known_api["proposal"]["library_api_compatibility"])
        self.assertFalse(known_api["proposal"]["applied"])
        self.assertIsNone(reported_version["template"])
        self.assertEqual(reported_version["status"], "manual_review")
        self.assertIn(
            "no validated compatibility range",
            " ".join(reported_version["validation"]["limitations"]),
        )

    def test_password_hash_context_selects_kdf_specific_guidance(self):
        bcrypt = recommend_finding({
            "rule_id": "CG014",
            "title": "Outdated bcrypt work factor",
            "api": "bcrypt.hashpw",
            "evidence": "bcrypt password hashing uses an embedded work factor of 10.",
        })
        pbkdf = recommend_finding({
            "rule_id": "CG014",
            "title": "Outdated PBKDF2 iteration count",
            "api": "hashlib.pbkdf2_hmac",
            "evidence": "PBKDF2 password hashing uses 1000 iterations.",
        })
        unknown = recommend_finding({
            "rule_id": "CG014",
            "title": "Password hashing issue",
        })
        api_only = recommend_finding({
            "rule_id": "CG014",
            "title": "Password hashing parameter issue",
            "api": "bcrypt.hashpw",
        })

        self.assertIn("bcrypt work factor", bcrypt["recommendation"])
        self.assertIn("PBKDF2 iteration count", pbkdf["recommendation"])
        self.assertIn("bcrypt work factor", api_only["recommendation"])
        self.assertEqual(unknown["status"], "manual_review")
        self.assertIn("no code correction", unknown["recommendation"].lower())

    def test_rsa_and_ecc_signature_findings_do_not_share_padding_guidance(self):
        rsa = recommend_finding({
            "rule_id": "CG015",
            "title": "RSA signature uses weak hash",
            "evidence": "RSA PSS signing uses weak hash SHA1.",
        })
        ecc = recommend_finding({
            "rule_id": "CG015",
            "title": "ECC ECDSA signature uses weak hash",
            "evidence": "ECDSA signing uses weak hash SHA1.",
        })

        self.assertIn("PSS signing", rsa["recommendation"])
        self.assertIn("ECDSA", ecc["recommendation"])
        self.assertNotIn("PSS signing", ecc["recommendation"])

    def test_proposal_validation_rejects_api_mismatch_invalid_syntax_and_secrets(self):
        finding = {
            "rule_id": "CG002",
            "title": "AES-GCM security configuration review",
            "mode": "GCM",
            "api": "Crypto.Cipher.AES.new",
            "evidence": "decrypt_and_verify() was not observed.",
        }
        advice = recommend_finding(finding)
        original = copy.deepcopy(finding)
        self.assertEqual(advice["validation"]["status"], "passed")

        wrong_api = copy.deepcopy(advice)
        wrong_api["template"]["compatible_apis"] = ["other.library.AES"]
        self.assertEqual(
            validate_remediation(finding, wrong_api)["status"],
            "invalid",
        )

        wrong_mode = copy.deepcopy(advice)
        wrong_mode["template"]["compatible_modes"] = ["CBC"]
        self.assertEqual(
            validate_remediation(finding, wrong_mode)["status"],
            "invalid",
        )

        malformed = copy.deepcopy(advice)
        malformed["proposal"]["applied"] = True
        self.assertEqual(
            validate_remediation(finding, malformed)["status"],
            "invalid",
        )

        invalid_syntax = copy.deepcopy(advice)
        invalid_syntax["template"]["code"] = "def broken(:\n    pass"
        self.assertEqual(
            validate_remediation(finding, invalid_syntax)["status"],
            "invalid",
        )

        secret = copy.deepcopy(advice)
        secret["template"]["code"] += "\napi_key = 'secret-value-here'\n"
        self.assertEqual(
            validate_remediation(finding, secret)["status"],
            "invalid",
        )
        self.assertEqual(finding, original)

    def test_fips_proposal_keeps_requirement_context_and_never_generates_code(self):
        finding = {
            "rule_id": None,
            "title": "ML-KEM randomness analysis",
            "operation": "ML-KEM.KeyGen",
            "parameter_set": "ML-KEM-768",
            "fips203_requirement_ids": ["F203-RNG-001"],
            "fips203_references": ["FIPS 203, Section 7.1"],
            "assessment_status": "not_assessed",
        }
        advice = recommend_finding(finding)

        self.assertEqual(advice["status"], "manual_review")
        self.assertIsNone(advice["template"])
        self.assertEqual(
            advice["validation"]["fips203_requirement_ids"],
            finding["fips203_requirement_ids"],
        )
        self.assertEqual(
            advice["validation"]["fips203_references"],
            finding["fips203_references"],
        )
        self.assertIn("approved random-bit generator", advice["recommendation"])
        self.assertFalse(advice["proposal"]["applied"])

    def test_redacts_sensitive_title_and_recommendation_input(self):
        advice = recommend_finding({
            "rule_id": "CG009",
            "title": "key = 'super-secret-value-that-must-not-leak'",
            "remediation": "Replace the key = 'super-secret-value-that-must-not-leak'.",
        })

        self.assertNotIn("super-secret-value-that-must-not-leak", repr(advice))


if __name__ == "__main__":
    unittest.main(verbosity=2)
