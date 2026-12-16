import importlib
import unittest

try:
    from .fips203_mapping import (
        FIPS203_MAPPINGS,
        OPERATIONS,
        get_mappings_by_operation,
        get_mappings_by_requirement,
    )
    from .fips203_requirements import (
        DETECTABILITY_VALUES,
        FIPS203_REQUIREMENTS,
        get_requirement,
    )
except ImportError:
    from fips203_mapping import (
        FIPS203_MAPPINGS,
        OPERATIONS,
        get_mappings_by_operation,
        get_mappings_by_requirement,
    )
    from fips203_requirements import (
        DETECTABILITY_VALUES,
        FIPS203_REQUIREMENTS,
        get_requirement,
    )


class FIPS203TraceabilityTests(unittest.TestCase):
    def test_mapping_requirement_ids_resolve_to_exactly_one_entry(self):
        for mapping in FIPS203_MAPPINGS:
            matches = [
                requirement
                for requirement in FIPS203_REQUIREMENTS
                if requirement["id"] == mapping["requirement_id"]
            ]
            with self.subTest(mapping=mapping):
                self.assertEqual(len(matches), 1)

    def test_official_references_agree_with_catalogue_entries(self):
        for mapping in FIPS203_MAPPINGS:
            requirement = get_requirement(mapping["requirement_id"])
            with self.subTest(mapping=mapping):
                self.assertIsNotNone(requirement)
                self.assertEqual(
                    mapping["official_reference"],
                    requirement["reference"],
                )

    def test_every_mapping_operation_is_valid(self):
        for mapping in FIPS203_MAPPINGS:
            with self.subTest(mapping=mapping):
                self.assertIn(mapping["operation"], OPERATIONS)

    def test_mapping_detectability_matches_catalogue_detectability(self):
        for mapping in FIPS203_MAPPINGS:
            requirement = get_requirement(mapping["requirement_id"])
            with self.subTest(mapping=mapping):
                self.assertIn(
                    mapping["static_analysis_detectability"],
                    DETECTABILITY_VALUES,
                )
                self.assertEqual(
                    mapping["static_analysis_detectability"],
                    requirement["static_analysis_detectability"],
                )

    def test_every_mapping_has_evidence_and_limitations(self):
        for mapping in FIPS203_MAPPINGS:
            with self.subTest(mapping=mapping):
                self.assertTrue(
                    mapping["expected_source_evidence"].strip()
                )
                self.assertTrue(mapping["limitations"].strip())
                requirement = get_requirement(mapping["requirement_id"])
                self.assertEqual(
                    mapping["expected_source_evidence"],
                    requirement["expected_source_evidence"],
                )
                self.assertEqual(
                    mapping["limitations"],
                    requirement["assessment_limitations"],
                )

    def test_no_duplicate_requirement_operation_pairs_exist(self):
        pairs = [
            (mapping["requirement_id"], mapping["operation"])
            for mapping in FIPS203_MAPPINGS
        ]
        self.assertEqual(len(pairs), len(set(pairs)))

    def test_lookup_results_are_consistent_in_both_directions(self):
        for mapping in FIPS203_MAPPINGS:
            requirement_id = mapping["requirement_id"]
            operation = mapping["operation"]
            with self.subTest(mapping=mapping):
                by_requirement = get_mappings_by_requirement(requirement_id)
                by_operation = get_mappings_by_operation(operation)
                self.assertIn(mapping, by_requirement)
                self.assertIn(mapping, by_operation)
                self.assertTrue(all(
                    item["requirement_id"] == requirement_id
                    for item in by_requirement
                ))
                self.assertTrue(all(
                    item["operation"] == operation
                    for item in by_operation
                ))

    def test_all_parameter_sets_have_appropriate_coverage(self):
        parameter_mappings = get_mappings_by_operation(
            "Parameter-set selection and validation"
        )
        parameter_ids = {
            mapping["requirement_id"]
            for mapping in parameter_mappings
        }
        self.assertIn("F203-PSET-001", parameter_ids)
        self.assertIn("F203-PSET-512", parameter_ids)
        self.assertIn("F203-PSET-768", parameter_ids)
        self.assertIn("F203-PSET-1024", parameter_ids)

    def test_unknown_ids_and_operations_fail_safely(self):
        self.assertIsNone(get_requirement("UNKNOWN"))
        self.assertEqual(get_mappings_by_requirement("UNKNOWN"), ())
        self.assertEqual(
            get_mappings_by_operation("unsupported-operation"),
            (),
        )

    def test_compliance_assessment_is_only_not_assessed(self):
        for mapping in FIPS203_MAPPINGS:
            with self.subTest(mapping=mapping):
                self.assertEqual(
                    mapping["compliance_assessment"],
                    "not_assessed",
                )
                self.assertNotIn(
                    "compliant",
                    mapping["compliance_assessment"].lower(),
                )
                self.assertNotIn(
                    "non-compliant",
                    mapping["compliance_assessment"].lower(),
                )

    def test_errata_metadata_is_explicit_and_not_authoritative(self):
        for requirement in FIPS203_REQUIREMENTS:
            errata = requirement["errata_status"].lower()
            with self.subTest(requirement=requirement["id"]):
                self.assertIn("errata", errata)
                self.assertIn("potential", errata)
                self.assertIn("not official changes", errata)
                self.assertIn("no new", errata)

    def test_catalogue_and_mapping_remain_deterministic_after_reload(self):
        requirements_module = importlib.reload(
            importlib.import_module("engine.fips203_requirements")
        )
        mapping_module = importlib.reload(
            importlib.import_module("engine.fips203_mapping")
        )

        repeated_requirements = tuple(
            dict(requirement)
            for requirement in requirements_module.get_fips203_requirements()
        )
        repeated_mappings = tuple(
            dict(mapping)
            for mapping in mapping_module.get_fips203_mappings()
        )

        self.assertEqual(repeated_requirements, tuple(
            dict(requirement)
            for requirement in FIPS203_REQUIREMENTS
        ))
        self.assertEqual(repeated_mappings, tuple(
            dict(mapping)
            for mapping in FIPS203_MAPPINGS
        ))


if __name__ == "__main__":
    unittest.main(verbosity=2)
