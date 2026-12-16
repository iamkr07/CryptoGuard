import unittest

try:
    from .fips203_mapping import get_mappings_by_requirement
    from .fips203_requirements import get_requirement
    from .mlkem_hash_analysis import (
        FIPS203_HASH_REFERENCES,
        FIPS203_SHAKE_LENGTH_NOTE,
        analyze_mlkem_hash_usage,
    )
except ImportError:
    from fips203_mapping import get_mappings_by_requirement
    from fips203_requirements import get_requirement
    from mlkem_hash_analysis import (
        FIPS203_HASH_REFERENCES,
        FIPS203_SHAKE_LENGTH_NOTE,
        analyze_mlkem_hash_usage,
    )


class MLKEMHashAnalysisTests(unittest.TestCase):
    def test_sha3_256_and_sha3_512_are_recognized_in_mlkem_context(self):
        source = (
            "import hashlib\n"
            "def mlkem_keygen(seed):\n"
            "    h256 = hashlib.sha3_256(seed)\n"
            "    h512 = hashlib.sha3_512(seed)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 2)
        self.assertEqual(
            [record["algorithm"] for record in records],
            ["SHA3-256", "SHA3-512"],
        )
        self.assertTrue(all(
            record["primitive_type"] == "hash"
            and record["operation_context"] == "ML-KEM.KeyGen"
            and record["context_source"] == "qualified_lexical_scope"
            for record in records
        ))
        self.assertTrue(all(
            record["fips203_assessment"] == "not_assessed"
            for record in records
        ))

    def test_direct_and_aliased_sha3_imports_are_resolved(self):
        source = (
            "from hashlib import sha3_256 as make_digest\n"
            "import hashlib as hl\n"
            "def mlkem_encaps(seed):\n"
            "    first = make_digest(seed)\n"
            "    second = hl.sha3_512(seed)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 2)
        self.assertEqual(
            {record["api_identity"] for record in records},
            {"hashlib.sha3_256", "hashlib.sha3_512"},
        )
        self.assertTrue(all(
            record["operation_context"] == "ML-KEM.Encaps"
            for record in records
        ))

    def test_pycryptodome_qualified_sha3_api_is_recognized(self):
        source = (
            "import Crypto.Hash.SHA3_256 as hash_module\n"
            "def kpke_encrypt(message):\n"
            "    return hash_module.new(message)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["algorithm"], "SHA3-256")
        self.assertEqual(
            records[0]["api_identity"],
            "Crypto.Hash.SHA3_256.new",
        )
        self.assertEqual(
            records[0]["operation_context"],
            "K-PKE.Encrypt",
        )

    def test_hashlib_new_static_algorithm_names_are_resolved(self):
        source = (
            "import hashlib\n"
            "def mlkem_encaps(seed):\n"
            "    digest = hashlib.new('sha3_256', seed)\n"
            "    xof = hashlib.new('shake_128', seed).digest(64)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(
            [record["algorithm"] for record in records],
            ["SHA3-256", "SHAKE128"],
        )
        self.assertEqual(records[0]["output_lengths"][0]["status"],
                         "not_applicable_fixed_output")
        self.assertEqual(records[1]["output_lengths"][0]["value"], 64)

    def test_shake128_and_shake256_literal_output_lengths_are_observed(self):
        source = (
            "import hashlib\n"
            "from Crypto.Hash import SHAKE256 as shake256\n"
            "def kpke_encrypt(seed):\n"
            "    first = hashlib.shake_128(seed).digest(64)\n"
            "    xof = shake256.new(seed)\n"
            "    second = xof.read(32)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(
            [record["algorithm"] for record in records],
            ["SHAKE128", "SHAKE256"],
        )
        self.assertEqual(
            [record["output_lengths"][0]["value"] for record in records],
            [64, 32],
        )
        self.assertTrue(all(
            record["output_lengths"][0]["status"] == "literal"
            for record in records
        ))
        self.assertTrue(all(
            record["operation_context"] == "K-PKE.Encrypt"
            for record in records
        ))

    def test_shake_output_length_can_resolve_a_literal_assignment(self):
        source = (
            "import hashlib\n"
            "def mlkem_keygen(seed):\n"
            "    length = 48\n"
            "    xof = hashlib.shake_256(seed)\n"
            "    return xof.digest(length)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["algorithm"], "SHAKE256")
        self.assertEqual(records[0]["output_lengths"][0]["status"], "literal")
        self.assertEqual(records[0]["output_lengths"][0]["value"], 48)
        self.assertEqual(
            records[0]["output_lengths"][0]["output_call"]["method"],
            "digest",
        )

    def test_shake_dynamic_missing_and_unresolved_lengths_are_distinct(self):
        source = (
            "import hashlib\n"
            "def mlkem_encaps(seed, requested_length):\n"
            "    dynamic = hashlib.shake_128(seed).digest(requested_length)\n"
            "    missing = hashlib.shake_256(seed).digest()\n"
            "    unconsumed = hashlib.shake_128(seed)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 3)
        lengths_by_line = {
            record["line"]: record["output_lengths"][0]["status"]
            for record in records
        }
        self.assertEqual(lengths_by_line[3], "dynamic")
        self.assertEqual(lengths_by_line[4], "missing")
        self.assertEqual(lengths_by_line[5], "unresolved")
        self.assertTrue(all(
            record["fips203_assessment"] == "not_assessed"
            for record in records
        ))

    def test_shake_literal_and_ambiguous_lengths_are_not_misclassified(self):
        source = (
            "import hashlib\n"
            "def mlkem_encaps(seed):\n"
            '    invalid_literal = hashlib.shake_128(seed).digest("64")\n'
            "    ambiguous = hashlib.shake_256(seed).digest(32, 64)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 2)
        self.assertEqual(
            records[0]["output_lengths"][0]["status"],
            "literal",
        )
        self.assertIsNone(records[0]["output_lengths"][0]["value"])
        self.assertEqual(
            records[0]["output_lengths"][0]["value_type"],
            "str",
        )
        self.assertEqual(
            records[1]["output_lengths"][0]["status"],
            "dynamic",
        )
        self.assertEqual(
            records[1]["output_lengths"][0]["argument"],
            "ambiguous",
        )

    def test_nested_hash_call_uses_recognized_mlkem_operation_context(self):
        source = (
            "import hashlib\n"
            "import mlkem\n"
            "keypair = mlkem.keygen(hashlib.sha3_512(seed))\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["operation_context"], "ML-KEM.KeyGen")
        self.assertEqual(
            records[0]["context_source"],
            "ancestor_operation_call",
        )

    def test_unrelated_hash_calls_are_not_assigned_mlkem_requirements(self):
        source = (
            "import hashlib\n"
            "def unrelated(data):\n"
            "    return hashlib.sha3_256(data)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0]["operation_context"])
        self.assertEqual(records[0]["context_status"], "unknown")
        self.assertEqual(records[0]["requirement_ids"], [])
        self.assertIsNone(records[0]["fips203_references"])

    def test_generic_keygen_name_does_not_establish_mlkem_context(self):
        source = (
            "import hashlib\n"
            "def keygen(seed):\n"
            "    return hashlib.sha3_256(seed)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 1)
        self.assertIsNone(records[0]["operation_context"])
        self.assertEqual(records[0]["requirement_ids"], [])

    def test_unknown_or_unsupported_apis_are_ignored(self):
        source = (
            "import hashlib\n"
            "import fake_crypto\n"
            "def mlkem_keygen(seed, configured_name):\n"
            "    a = hashlib.sha256(seed)\n"
            "    b = hashlib.new(configured_name, seed)\n"
            "    c = fake_crypto.shake_128(seed).digest(32)\n"
        )
        self.assertEqual(analyze_mlkem_hash_usage(source), [])

    def test_requirement_ids_resolve_to_catalogue_and_mapping(self):
        source = (
            "import hashlib\n"
            "def kpke_sample_ntt(seed):\n"
            "    return hashlib.shake_128(seed).digest(64)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(
            set(records[0]["requirement_ids"]),
            {"F203-HASH-001", "F203-SAMPLE-001"},
        )
        for requirement_id in records[0]["requirement_ids"]:
            with self.subTest(requirement_id=requirement_id):
                self.assertIsNotNone(get_requirement(requirement_id))
                self.assertTrue(
                    get_mappings_by_requirement(requirement_id),
                )
        self.assertIn(
            "Hash and XOF operations",
            records[0]["mapping_operations"],
        )

    def test_input_literals_and_sensitive_values_are_redacted(self):
        source = (
            "import hashlib\n"
            "def mlkem_keygen(seed):\n"
            '    return hashlib.sha3_256(b"PRIVATE_KEY_AND_SEED")\n'
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 1)
        serialized = repr(records)
        self.assertNotIn("PRIVATE_KEY_AND_SEED", serialized)
        self.assertEqual(
            records[0]["arguments"][0]["value_kind"],
            "literal_bytes",
        )

    def test_duplicate_calls_are_reported_once_and_sha3_output_is_fixed(self):
        source = (
            "import hashlib\n"
            "def mlkem_keygen(seed):\n"
            "    a = hashlib.sha3_256(seed)\n"
            "    b = hashlib.sha3_256(seed)\n"
        )
        records = analyze_mlkem_hash_usage(source)
        self.assertEqual(len(records), 2)
        self.assertEqual(
            [record["output_lengths"][0]["status"] for record in records],
            ["not_applicable_fixed_output"] * 2,
        )
        locations = {(record["line"], record["column"]) for record in records}
        self.assertEqual(len(locations), 2)

    def test_fips_references_and_shake_length_units_are_explicit(self):
        requirement = get_requirement("F203-HASH-001")
        self.assertIn("Section 4.1", FIPS203_HASH_REFERENCES)
        self.assertIn("Section 4.2", FIPS203_HASH_REFERENCES)
        self.assertEqual(
            FIPS203_HASH_REFERENCES,
            requirement["reference"],
        )
        self.assertIn("bits", FIPS203_SHAKE_LENGTH_NOTE)
        self.assertIn("byte count", FIPS203_SHAKE_LENGTH_NOTE)
        source = (
            "import hashlib\n"
            "def mlkem_encaps(seed):\n"
            "    return hashlib.shake_128(seed).digest(64)\n"
        )
        record = analyze_mlkem_hash_usage(source)[0]
        self.assertEqual(
            record["output_length_unit"],
            "source API; not normalized to FIPS 203 notation",
        )
        self.assertEqual(record["fips203_assessment"], "not_assessed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
