import unittest

try:
    from .fips203_mapping import (
        FIPS203_MAPPINGS,
        OPERATIONS,
        get_fips203_mappings,
        get_mappings_by_operation,
        get_mappings_by_requirement,
    )
    from .fips203_requirements import (
        DETECTABILITY_VALUES,
        FIPS203_REQUIREMENTS,
    )
except ImportError:
    from fips203_mapping import (
        FIPS203_MAPPINGS,
        OPERATIONS,
        get_fips203_mappings,
        get_mappings_by_operation,
        get_mappings_by_requirement,
    )
    from fips203_requirements import (
        DETECTABILITY_VALUES,
        FIPS203_REQUIREMENTS,
    )


REQUIRED_FIELDS = {
    "requirement_id",
    "operation",
    "applicability_explanation",
    "expected_source_evidence",
    "static_analysis_detectability",
    "limitations",
}


class FIPS203MappingTests(unittest.TestCase):
    def test_catalogue_loads_for_mapping_module(self):
        mappings = get_fips203_mappings()
        self.assertIsInstance(mappings, tuple)
        self.assertGreater(len(mappings), 0)
        self.assertEqual(mappings, FIPS203_MAPPINGS)

    def test_every_mapping_has_required_fields(self):
        for mapping in FIPS203_MAPPINGS:
            with self.subTest(
                requirement=mapping["requirement_id"],
                operation=mapping["operation"],
            ):
                self.assertTrue(REQUIRED_FIELDS.issubset(mapping))
                for field in REQUIRED_FIELDS:
                    self.assertIsInstance(mapping[field], str)
                    self.assertTrue(mapping[field].strip())

    def test_every_mapping_references_a_valid_catalogue_id(self):
        valid_ids = {
            requirement["id"]
            for requirement in FIPS203_REQUIREMENTS
        }
        for mapping in FIPS203_MAPPINGS:
            with self.subTest(mapping=mapping):
                self.assertIn(mapping["requirement_id"], valid_ids)
                self.assertIn("FIPS 203", mapping["official_reference"])

    def test_all_parameter_sets_are_represented_where_applicable(self):
        parameter_set_mappings = {
            mapping["requirement_id"]
            for mapping in FIPS203_MAPPINGS
            if mapping["operation"] == "Parameter-set selection and validation"
        }
        self.assertTrue({
            "F203-PSET-512",
            "F203-PSET-768",
            "F203-PSET-1024",
        }.issubset(parameter_set_mappings))

    def test_keygen_encaps_and_decaps_mappings_are_available(self):
        operation_names = {mapping["operation"] for mapping in FIPS203_MAPPINGS}
        self.assertTrue({
            "ML-KEM.KeyGen",
            "ML-KEM.Encaps",
            "ML-KEM.Decaps",
        }.issubset(operation_names))

    def test_internal_kpke_components_are_represented(self):
        operation_names = {mapping["operation"] for mapping in FIPS203_MAPPINGS}
        self.assertTrue({
            "K-PKE.KeyGen",
            "K-PKE.Encrypt",
            "K-PKE.Decrypt",
        }.issubset(operation_names))

    def test_polynomial_encoding_mapping_uses_existing_encoding_requirement(self):
        mappings = get_mappings_by_operation(
            "Polynomial encoding and decoding"
        )
        self.assertEqual(
            [mapping["requirement_id"] for mapping in mappings],
            ["F203-VAL-001"],
        )
        self.assertIn("Section 4.2", mappings[0]["official_reference"])
        self.assertIn("Section 7.3", mappings[0]["official_reference"])

    def test_all_supported_operations_are_mapped(self):
        operation_names = {mapping["operation"] for mapping in FIPS203_MAPPINGS}
        self.assertTrue(set(OPERATIONS).issubset(operation_names))

    def test_no_duplicate_requirement_operation_pairs_exist(self):
        pairs = [
            (mapping["requirement_id"], mapping["operation"])
            for mapping in FIPS203_MAPPINGS
        ]
        self.assertEqual(len(pairs), len(set(pairs)))

    def test_randomness_mappings_preserve_rbg_scope(self):
        for operation in ("ML-KEM.KeyGen", "ML-KEM.Encaps"):
            with self.subTest(operation=operation):
                mappings = [
                    mapping
                    for mapping in FIPS203_MAPPINGS
                    if mapping["requirement_id"] == "F203-RNG-001"
                    and mapping["operation"] == operation
                ]
                self.assertEqual(len(mappings), 1)
                self.assertIn("approved RBG", mappings[0]["applicability_explanation"])
                self.assertIn("minimum strength", mappings[0]["applicability_explanation"])

        kpke_mapping = next(
            mapping
            for mapping in FIPS203_MAPPINGS
            if mapping["requirement_id"] == "F203-RNG-001"
            and mapping["operation"] == "K-PKE.KeyGen"
        )
        self.assertIn("does not assert", kpke_mapping["applicability_explanation"])

    def test_lookup_helpers_return_correct_results(self):
        keygen = get_mappings_by_operation("ML-KEM.KeyGen")
        self.assertGreater(len(keygen), 0)
        self.assertTrue(all(
            mapping["operation"] == "ML-KEM.KeyGen"
            for mapping in keygen
        ))

        kg_requirements = get_mappings_by_requirement("F203-KG-001")
        self.assertEqual(
            [mapping["operation"] for mapping in kg_requirements],
            ["ML-KEM.KeyGen"],
        )

    def test_unknown_operations_and_requirements_are_handled_safely(self):
        self.assertEqual(get_mappings_by_operation("unknown.operation"), ())
        self.assertEqual(get_mappings_by_requirement("UNKNOWN"), ())

    def test_detectability_classifications_are_valid(self):
        for mapping in FIPS203_MAPPINGS:
            with self.subTest(mapping=mapping):
                self.assertIn(
                    mapping["static_analysis_detectability"],
                    DETECTABILITY_VALUES,
                )

    def test_mappings_are_deterministic_and_defensive_copies_are_returned(self):
        first = get_fips203_mappings()
        second = get_fips203_mappings()
        self.assertEqual(first, second)

        keygen = get_mappings_by_operation("ML-KEM.KeyGen")
        keygen[0]["limitations"] = "changed copy"
        fresh = get_mappings_by_operation("ML-KEM.KeyGen")
        self.assertNotEqual(
            fresh[0]["limitations"],
            "changed copy",
        )

    def test_mappings_do_not_claim_compliance(self):
        for mapping in FIPS203_MAPPINGS:
            with self.subTest(mapping=mapping):
                self.assertEqual(
                    mapping["compliance_assessment"],
                    "not_assessed",
                )


if __name__ == "__main__":
    unittest.main(verbosity=2)
