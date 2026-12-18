import unittest

try:
    from .fips203_mapping import get_mappings_by_operation
    from .fips203_requirements import get_requirement
    from .mlkem_randomness_analysis import analyze_mlkem_randomness
    from .scanner import scan_code
except ImportError:
    from fips203_mapping import get_mappings_by_operation
    from fips203_requirements import get_requirement
    from mlkem_randomness_analysis import analyze_mlkem_randomness
    from scanner import scan_code


class MLKEMRandomnessAnalysisTests(unittest.TestCase):
    def test_secure_random_api_alias_flow_into_keygen_is_observed(self):
        source = (
            "import mlkem\n"
            "from secrets import token_bytes as secure_bytes\n"
            "seed_value = secure_bytes(32)\n"
            "keypair = mlkem.keygen(seed=seed_value)\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["operation"], "ML-KEM.KeyGen")
        self.assertEqual(
            record["randomness_source_status"],
            "cryptographic_api_pattern",
        )
        self.assertEqual(record["source_api"], "secrets.token_bytes")
        self.assertEqual(record["source_line"], 3)
        self.assertEqual(
            record["source_column"],
            source.splitlines()[2].index("secure_bytes") + 1,
        )
        self.assertEqual(record["operation_line"], 4)
        self.assertEqual(record["source_flow"], "assignment")
        self.assertEqual(record["input_roles"], ["seed"])
        self.assertIsNone(record["rule_id"])
        self.assertEqual(record["fips203_assessment"], "not_assessed")
        self.assertIn("F203-RNG-001", record["requirement_ids"])
        self.assertIn("does not establish runtime entropy", record["evidence"])

    def test_secure_random_api_module_and_crypto_aliases_are_recognized(self):
        source = (
            "import mlkem\n"
            "import os as system_os\n"
            "from Crypto.Random import get_random_bytes as secure_bytes\n"
            "keypair = mlkem.keygen(\n"
            "    d=system_os.urandom(32), z=secure_bytes(32)\n"
            ")\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 2)
        self.assertEqual(
            {record["source_api"] for record in records},
            {"os.urandom", "Crypto.Random.get_random_bytes"},
        )
        self.assertTrue(all(
            record["randomness_source_status"]
            == "cryptographic_api_pattern"
            for record in records
        ))
        self.assertTrue(all(
            record["source_flows_to_multiple_inputs"] is False
            for record in records
        ))

    def test_positional_keygen_d_z_inputs_follow_imported_api_aliases(self):
        source = (
            "from mlkem import KeyGen as generate\n"
            "from secrets import token_bytes as entropy_bytes\n"
            "d_seed = entropy_bytes(32)\n"
            "z_seed = entropy_bytes(32)\n"
            "keypair = generate(d_seed, z_seed)\n"
        )

        records = analyze_mlkem_randomness(source)

        self.assertEqual(len(records), 2)
        self.assertEqual(
            [record["input_roles"] for record in records],
            [["d"], ["z"]],
        )
        self.assertTrue(all(
            record["randomness_source_status"] == "cryptographic_api_pattern"
            and record["source_api"] == "secrets.token_bytes"
            for record in records
        ))

    def test_positional_encaps_m_literal_is_reported_without_contents(self):
        source = (
            "from mlkem import Encaps as encapsulate\n"
            'result = encapsulate(public_key, b"\\x00" * 32)\n'
        )

        records = analyze_mlkem_randomness(source)

        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["input_roles"], ["m"])
        self.assertEqual(records[0]["randomness_source_status"], "literal_input")
        self.assertNotIn("\\x00", repr(records))

    def test_positional_keygen_fixed_d_z_vectors_are_observed(self):
        source = (
            "import mlkem\n"
            'keypair = mlkem.keygen(b"\\x00" * 32, b"\\x01" * 32)\n'
        )

        records = analyze_mlkem_randomness(source)

        self.assertEqual(len(records), 2)
        self.assertEqual(
            [record["input_roles"] for record in records],
            [["d"], ["z"]],
        )
        self.assertTrue(all(
            record["randomness_source_status"] == "literal_input"
            for record in records
        ))
        self.assertNotIn("\\x00", repr(records))

    def test_positional_unrelated_options_are_not_randomness(self):
        source = (
            "import mlkem\n"
            'keypair = mlkem.keygen(configuration, "ML-KEM-768")\n'
            "result = mlkem.encaps(public_key, operation_mode, options)\n"
        )

        records = analyze_mlkem_randomness(source)

        self.assertEqual(len(records), 2)
        self.assertTrue(all(
            record["randomness_source_status"] == "not_exposed"
            for record in records
        ))

    def test_insecure_random_api_is_detected_in_encaps_context(self):
        source = (
            "import mlkem\n"
            "import random as rng\n"
            "ciphertext, shared_secret = mlkem.encaps(\n"
            "    public_key, m=rng.getrandbits(256)\n"
            ")\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["operation"], "ML-KEM.Encaps")
        self.assertEqual(
            record["randomness_source_status"],
            "insecure_random_api",
        )
        self.assertEqual(record["source_api"], "random.getrandbits")
        self.assertEqual(record["rule_id"], "CG008")
        self.assertEqual(record["external_rule_id"], "CG008")
        self.assertEqual(record["severity"], "HIGH")
        self.assertTrue(record["existing_cg008_reused"])
        self.assertFalse(record["report_as_new_finding"])
        self.assertEqual(record["fips203_assessment"], "not_assessed")
        self.assertEqual(
            set(record["requirement_ids"]),
            {"F203-ENC-002", "F203-RNG-001"},
        )

    def test_assignment_flow_reuses_existing_cg008_without_duplicate_record(self):
        source = (
            "import mlkem\n"
            "import random as rng\n"
            "from Crypto.Cipher import AES\n"
            "seed_value = rng.randint(0, 255)\n"
            "keypair = mlkem.keygen(seed=seed_value)\n"
            "cipher = AES.new(seed_value, AES.MODE_EAX)\n"
        )
        scanner_findings = scan_code(source)
        analysis_records = analyze_mlkem_randomness(source)
        cg008_findings = [
            item for item in scanner_findings
            if item.get("rule_id") == "CG008"
        ]
        cg012_findings = [
            item for item in scanner_findings
            if item.get("rule_id") == "CG012"
        ]
        self.assertEqual(len(cg008_findings), 1)
        self.assertEqual(cg012_findings, [])
        self.assertEqual(len(analysis_records), 1)
        self.assertEqual(analysis_records[0]["rule_id"], "CG008")
        self.assertTrue(analysis_records[0]["existing_cg008_reused"])
        self.assertFalse(analysis_records[0]["report_as_new_finding"])
        self.assertEqual(
            analysis_records[0]["source_line"],
            cg008_findings[0]["line"],
        )

    def test_generic_random_usage_without_mlkem_context_is_ignored(self):
        source = (
            "import random\n"
            "number = random.random()\n"
            "roll = random.randint(1, 6)\n"
        )
        self.assertEqual(analyze_mlkem_randomness(source), [])

    def test_dynamic_seed_input_is_explicitly_unresolved(self):
        source = (
            "import mlkem\n"
            "def make_key(seed):\n"
            "    return mlkem.keygen(seed=seed)\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(
            records[0]["status"],
            "unresolved_randomness_source",
        )
        self.assertEqual(
            records[0]["randomness_source_status"],
            "unresolved_source",
        )
        self.assertEqual(records[0]["source_api"], None)
        self.assertEqual(records[0]["fips203_assessment"], "not_assessed")

    def test_dynamic_keyword_and_positional_inputs_are_explicitly_unresolved(self):
        source = (
            "import mlkem\n"
            "keypair = mlkem.keygen(**runtime_options)\n"
            "ciphertext, secret = mlkem.encaps(*runtime_inputs)\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 2)
        self.assertTrue(all(
            record["randomness_source_status"] == "unresolved_source"
            for record in records
        ))
        self.assertEqual(
            {tuple(record["input_roles"]) for record in records},
            {
                ("dynamic_keyword_inputs",),
                ("dynamic_positional_inputs",),
            },
        )

    def test_unknown_seed_wrapper_with_literal_argument_is_not_mislabeled_literal(self):
        source = (
            "import mlkem\n"
            "keypair = mlkem.keygen(seed=derive_seed(42))\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(
            records[0]["randomness_source_status"],
            "unresolved_source",
        )
        self.assertNotEqual(records[0]["status"], "literal_randomness_input")

    def test_conditional_seed_assignment_is_not_overstated_as_resolved(self):
        source = (
            "import mlkem\n"
            "from secrets import token_bytes\n"
            "if use_secure_source:\n"
            "    seed_value = token_bytes(32)\n"
            "keypair = mlkem.keygen(seed=seed_value)\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(
            records[0]["randomness_source_status"],
            "unresolved_source",
        )
        self.assertEqual(records[0]["source_api"], None)

    def test_function_local_conditional_assignment_shadows_module_seed(self):
        source = (
            "import mlkem\n"
            "from secrets import token_bytes\n"
            "seed_value = token_bytes(32)\n"
            "def make_key(use_dynamic):\n"
            "    if use_dynamic:\n"
            "        seed_value = get_runtime_seed()\n"
            "    return mlkem.keygen(seed=seed_value)\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(
            records[0]["randomness_source_status"],
            "unresolved_source",
        )
        self.assertIsNone(records[0]["source_api"])

    def test_randomness_hidden_behind_operation_api_is_not_called_missing(self):
        source = (
            "import mlkem\n"
            "keypair = mlkem.keygen()\n"
            "ciphertext, shared_secret = mlkem.encaps(public_key)\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 2)
        self.assertEqual(
            {record["operation"] for record in records},
            {"ML-KEM.KeyGen", "ML-KEM.Encaps"},
        )
        self.assertTrue(all(
            record["status"] == "randomness_not_exposed_by_callsite"
            for record in records
        ))
        self.assertTrue(all(
            record["randomness_source_status"] == "not_exposed"
            for record in records
        ))

    def test_literal_seed_is_reported_without_disclosing_its_contents(self):
        source = (
            "import mlkem\n"
            'keypair = mlkem.keygen(seed=b"PRIVATE_TEST_SEED_VALUE")\n'
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["status"], "literal_randomness_input")
        self.assertEqual(
            records[0]["randomness_source_status"],
            "literal_input",
        )
        self.assertNotIn("PRIVATE_TEST_SEED_VALUE", repr(records))
        self.assertEqual(records[0]["fips203_assessment"], "not_assessed")

    def test_reused_seed_alias_is_exposed_as_flow_not_as_compliance_claim(self):
        source = (
            "import mlkem\n"
            "from secrets import token_bytes\n"
            "seed_value = token_bytes(32)\n"
            "keypair = mlkem.keygen(d=seed_value, z=seed_value)\n"
        )
        records = analyze_mlkem_randomness(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(
            records[0]["input_roles"],
            ["d", "z"],
        )
        self.assertTrue(records[0]["source_flows_to_multiple_inputs"])
        self.assertEqual(records[0]["fips203_assessment"], "not_assessed")
        self.assertNotIn("reuse violates FIPS", records[0]["evidence"])

    def test_each_emitted_requirement_id_exists_and_maps_to_operation(self):
        source = (
            "import mlkem\n"
            "keypair = mlkem.keygen(seed=make_seed())\n"
            "ciphertext, secret = mlkem.encaps(public_key, m=make_coins())\n"
        )
        for record in analyze_mlkem_randomness(source):
            expected_ids = (
                {"F203-KG-001", "F203-RNG-001"}
                if record["operation"] == "ML-KEM.KeyGen"
                else {"F203-ENC-002", "F203-RNG-001"}
            )
            self.assertEqual(
                set(record["requirement_ids"]),
                expected_ids,
            )
            operation_mapping_ids = {
                mapping["requirement_id"]
                for mapping in get_mappings_by_operation(
                    record["operation"],
                )
            }
            for requirement_id in record["requirement_ids"]:
                with self.subTest(
                    operation=record["operation"],
                    requirement_id=requirement_id,
                ):
                    self.assertIsNotNone(get_requirement(requirement_id))
                    self.assertIn(requirement_id, operation_mapping_ids)

    def test_records_are_deduplicated_and_never_emit_cg012(self):
        source = (
            "import mlkem\n"
            "import random\n"
            "seed_value = random.random()\n"
            "first = mlkem.keygen(seed=seed_value)\n"
            "second = mlkem.keygen(seed=seed_value)\n"
        )
        records = analyze_mlkem_randomness(source)
        keys = {
            (
                record["operation"],
                record["operation_line"],
                record["source_line"],
                record["source_column"],
                record["source_api"],
            )
            for record in records
        }
        self.assertEqual(len(records), 2)
        self.assertEqual(len(keys), 2)
        self.assertTrue(all(
            record["rule_id"] != "CG012"
            for record in records
        ))


if __name__ == "__main__":
    unittest.main(verbosity=2)
