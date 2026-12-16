import unittest

try:
    from .fips203_requirements import (
        APPLICABILITY_VALUES,
        DETECTABILITY_VALUES,
        FIPS203_REQUIREMENTS,
        get_fips203_requirements,
        get_requirement,
    )
except ImportError:
    from fips203_requirements import (
        APPLICABILITY_VALUES,
        DETECTABILITY_VALUES,
        FIPS203_REQUIREMENTS,
        get_fips203_requirements,
        get_requirement,
    )


REQUIRED_FIELDS = {
    "id",
    "reference",
    "title",
    "description",
    "normative_requirement",
    "applicable_operation",
    "applicability_conditions",
    "expected_source_evidence",
    "static_analysis_detectability",
    "assessment_limitations",
    "source_publication",
    "errata_status",
}


class FIPS203RequirementsTests(unittest.TestCase):
    def test_catalogue_loads_successfully(self):
        requirements = get_fips203_requirements()
        self.assertIsInstance(requirements, tuple)
        self.assertGreater(len(requirements), 0)
        self.assertEqual(requirements, FIPS203_REQUIREMENTS)

    def test_every_entry_has_all_required_fields(self):
        for requirement in FIPS203_REQUIREMENTS:
            with self.subTest(requirement=requirement["id"]):
                self.assertTrue(REQUIRED_FIELDS.issubset(requirement))
                for field in REQUIRED_FIELDS:
                    self.assertIsInstance(requirement[field], str)
                    self.assertTrue(requirement[field].strip())

    def test_requirement_ids_are_unique(self):
        ids = [requirement["id"] for requirement in FIPS203_REQUIREMENTS]
        self.assertEqual(len(ids), len(set(ids)))

    def test_references_and_applicability_values_are_valid(self):
        for requirement in FIPS203_REQUIREMENTS:
            with self.subTest(requirement=requirement["id"]):
                self.assertIn("FIPS 203", requirement["reference"])
                applicability = requirement["applicable_operation"]
                if applicability.startswith("ML-KEM-"):
                    self.assertIn(applicability, APPLICABILITY_VALUES)
                else:
                    self.assertIn(applicability, APPLICABILITY_VALUES)
                self.assertNotIn("SP 800-227", requirement["reference"])
                self.assertNotIn("FIPS 140-3", requirement["reference"])

    def test_all_parameter_sets_are_represented_where_applicable(self):
        ids = {
            requirement["applicable_operation"]
            for requirement in FIPS203_REQUIREMENTS
        }
        self.assertTrue({
            "ML-KEM-512",
            "ML-KEM-768",
            "ML-KEM-1024",
        }.issubset(ids))

    def test_parameter_set_references_use_algorithm_and_parameter_sections(self):
        requirement = get_requirement("F203-PSET-001")
        for section in ("Section 7.1", "Section 7.2", "Section 7.3", "Section 8"):
            with self.subTest(section=section):
                self.assertIn(section, requirement["reference"])
        self.assertNotIn("Section 4", requirement["reference"])

        for requirement_id in ("F203-PSET-512", "F203-PSET-768", "F203-PSET-1024"):
            with self.subTest(requirement_id=requirement_id):
                parameter_requirement = get_requirement(requirement_id)
                self.assertIn("Section 8", parameter_requirement["reference"])
                self.assertNotIn("Section 4", parameter_requirement["reference"])

    def test_parameter_set_catalogue_records_minimum_strengths(self):
        expected_strengths = {
            "F203-PSET-512": "128 bits",
            "F203-PSET-768": "192 bits",
            "F203-PSET-1024": "256 bits",
        }
        for requirement_id, strength in expected_strengths.items():
            with self.subTest(requirement_id=requirement_id):
                requirement = get_requirement(requirement_id)
                self.assertIn(strength, requirement["description"])

    def test_detectability_classifications_are_valid(self):
        for requirement in FIPS203_REQUIREMENTS:
            with self.subTest(requirement=requirement["id"]):
                self.assertIn(
                    requirement["static_analysis_detectability"],
                    DETECTABILITY_VALUES,
                )

    def test_source_and_errata_metadata_are_present(self):
        for requirement in FIPS203_REQUIREMENTS:
            with self.subTest(requirement=requirement["id"]):
                self.assertIn(
                    "NIST FIPS 203",
                    requirement["source_publication"],
                )
                self.assertIn(
                    "errata",
                    requirement["errata_status"].lower(),
                )

    def test_randomness_entry_separates_algorithm_inputs_from_entropy_guidance(self):
        requirement = get_requirement("F203-RNG-001")
        self.assertIsNotNone(requirement)
        self.assertIn("Section 3.3", requirement["reference"])
        self.assertIn("Section 6.1", requirement["reference"])
        self.assertIn("Section 7.1", requirement["reference"])
        self.assertIn("Section 7.2", requirement["reference"])
        self.assertIn("Section 8", requirement["reference"])
        self.assertIn("approved RBG", requirement["normative_requirement"])
        for standard in ("SP 800-90A", "SP 800-90B", "SP 800-90C"):
            with self.subTest(standard=standard):
                self.assertIn(standard, requirement["description"])
                self.assertIn(standard, requirement["normative_requirement"])
        self.assertIn(
            "generated by the cryptographic module",
            requirement["description"],
        )
        for strength in ("128 bits", "192 bits", "256 bits"):
            with self.subTest(strength=strength):
                self.assertIn(strength, requirement["normative_requirement"])
        self.assertIn(
            "cannot establish that an RBG is approved or validated",
            requirement["assessment_limitations"],
        )
        self.assertIn(
            "cryptographic-module boundary",
            requirement["assessment_limitations"],
        )
        self.assertIn(
            "external referenced standards",
            requirement["assessment_limitations"],
        )

    def test_hash_and_sampling_references_match_local_fips_203_sections(self):
        hash_requirement = get_requirement("F203-HASH-001")
        sampling_requirement = get_requirement("F203-SAMPLE-001")
        ntt_requirement = get_requirement("F203-NTT-001")
        self.assertIn("Section 4.1", hash_requirement["reference"])
        self.assertIn("Section 4.2", hash_requirement["reference"])
        self.assertIn("Section 4.2", sampling_requirement["reference"])
        self.assertIn("Section 5", sampling_requirement["reference"])
        self.assertIn("Section 2.4.5", ntt_requirement["reference"])
        self.assertIn("Section 4.3.1", ntt_requirement["reference"])
        self.assertNotIn("Section 8", hash_requirement["reference"])
        self.assertNotIn("Section 8", sampling_requirement["reference"])

    def test_mlkem_and_kpke_operation_references_use_their_toc_sections(self):
        expected_sections = {
            "F203-KG-001": "Section 7.1",
            "F203-KG-002": "Section 7.1",
            "F203-ENC-001": "Section 7.2",
            "F203-ENC-002": "Section 7.2",
            "F203-DEC-001": "Section 7.3",
            "F203-DEC-002": "Section 7.3",
            "F203-DEC-003": "Section 7.3",
            "F203-KPKE-001": "Section 5.1",
            "F203-KPKE-002": "Section 5.2",
            "F203-KPKE-003": "Section 5.3",
            "F203-VAL-001": "Section 4.2",
            "F203-SS-001": "Section 7.2",
        }
        for requirement_id, section in expected_sections.items():
            with self.subTest(requirement_id=requirement_id):
                self.assertIn(
                    section,
                    get_requirement(requirement_id)["reference"],
                )

    def test_catalogue_is_deterministic_and_has_no_duplicate_entries(self):
        first = get_fips203_requirements()
        second = get_fips203_requirements()
        self.assertEqual(first, second)
        serializations = [
            tuple(sorted(requirement.items()))
            for requirement in first
        ]
        self.assertEqual(len(serializations), len(set(serializations)))

    def test_lookup_helper_returns_a_copy_or_none(self):
        requirement = get_requirement("F203-PSET-001")
        self.assertIsNotNone(requirement)
        requirement["title"] = "changed copy"
        self.assertEqual(
            get_requirement("F203-PSET-001")["title"],
            "Supported ML-KEM parameter sets",
        )
        self.assertIsNone(get_requirement("UNKNOWN"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
