import unittest

try:
    from .mlkem_operation_analysis import (
        analyze_kpke_operations,
        analyze_mlkem_polynomial_operations,
        analyze_mlkem_encaps,
        analyze_mlkem_decaps,
        analyze_mlkem_keygen,
    )
except ImportError:
    from mlkem_operation_analysis import (
        analyze_kpke_operations,
        analyze_mlkem_polynomial_operations,
        analyze_mlkem_encaps,
        analyze_mlkem_decaps,
        analyze_mlkem_keygen,
    )


class MLKEMOperationAnalysisTests(unittest.TestCase):
    def test_direct_keygen_recognition_and_source_line(self):
        source = (
            "import mlkem\n"
            'keypair = mlkem.keygen(parameter_set="ML-KEM-768")\n'
        )
        records = analyze_mlkem_keygen(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["operation"], "ML-KEM.KeyGen")
        self.assertEqual(record["line"], 2)
        self.assertEqual(record["column"], 11)
        self.assertEqual(record["parameter_set"], "ML-KEM-768")
        self.assertEqual(record["parameter_set_status"], "resolved")

    def test_imported_alias_recognition(self):
        source = (
            "from mlkem import KeyGen as GenerateKeyPair\n"
            "keypair = GenerateKeyPair(parameter_set='ML-KEM-512')\n"
        )
        records = analyze_mlkem_keygen(source)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["parameter_set"], "ML-KEM-512")
        self.assertIn("GenerateKeyPair", records[0]["source_api"])

    def test_all_three_parameter_sets_are_mapped(self):
        source = (
            "import mlkem\n"
            'a = mlkem.keygen(parameter_set="ML-KEM-512")\n'
            'b = mlkem.keygen(parameter_set="ML-KEM-768")\n'
            'c = mlkem.keygen(parameter_set="ML-KEM-1024")\n'
        )
        records = analyze_mlkem_keygen(source)
        self.assertEqual(
            [record["parameter_set"] for record in records],
            ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
        )
        self.assertIn("F203-PSET-512", records[0]["requirement_ids"])
        self.assertIn("F203-PSET-768", records[1]["requirement_ids"])
        self.assertIn("F203-PSET-1024", records[2]["requirement_ids"])

    def test_keygen_maps_existing_fips203_requirements(self):
        records = analyze_mlkem_keygen(
            'import mlkem\n'
            'keypair = mlkem.keygen(parameter_set="ML-KEM-768")\n'
        )
        requirement_ids = records[0]["requirement_ids"]
        self.assertTrue({
            "F203-PSET-001",
            "F203-PSET-768",
            "F203-KG-001",
            "F203-KG-002",
            "F203-RNG-001",
            "F203-KPKE-001",
        }.issubset(set(requirement_ids)))

    def test_statically_visible_arguments_are_extracted(self):
        source = (
            "import mlkem\n"
            'keypair = mlkem.keygen("ML-KEM-1024", seed_name)\n'
        )
        records = analyze_mlkem_keygen(source)
        arguments = records[0]["arguments"]
        self.assertEqual(arguments[0]["kind"], "positional")
        self.assertEqual(arguments[0]["index"], 0)
        self.assertEqual(arguments[0]["value_kind"], "literal")
        self.assertEqual(arguments[0]["value_type"], "str")
        self.assertNotIn("value", arguments[0])
        self.assertEqual(arguments[1]["kind"], "positional")
        self.assertEqual(arguments[1]["value_name"], "seed_name")

    def test_keyword_argument_and_assigned_return_are_recorded(self):
        source = (
            "import mlkem\n"
            'result: object = mlkem.keygen(parameter_set="ML-KEM-512")\n'
        )
        records = analyze_mlkem_keygen(source)
        record = records[0]
        self.assertTrue(any(
            argument["kind"] == "keyword"
            and argument["name"] == "parameter_set"
            for argument in record["arguments"]
        ))
        self.assertEqual(record["assigned_results"], ["result"])
        self.assertFalse(record["returned_directly"])

    def test_direct_return_is_recorded_without_key_material(self):
        source = (
            "from mlkem import KeyGen\n"
            "def create_keypair():\n"
            '    return KeyGen(parameter_set="ML-KEM-768")\n'
        )
        records = analyze_mlkem_keygen(source)
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["returned_directly"])
        self.assertEqual(records[0]["assigned_results"], [])

    def test_dynamic_parameter_set_is_explicitly_unknown(self):
        records = analyze_mlkem_keygen(
            "import mlkem\n"
            "keypair = mlkem.keygen(parameter_set=configured_parameter_set)\n"
        )
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertIsNone(record["parameter_set"])
        self.assertEqual(record["parameter_set_status"], "unknown")
        self.assertIn("dynamically unresolved", record["evidence"])

    def test_unrelated_keygen_function_is_not_recognized(self):
        source = (
            "def keygen(data):\n"
            '    return data\n'
            'keypair = keygen("ML-KEM-768")\n'
        )
        self.assertEqual(analyze_mlkem_keygen(source), [])

    def test_no_duplicate_analysis_records(self):
        source = (
            "import mlkem as kem\n"
            'a = kem.keygen(parameter_set="ML-KEM-512")\n'
        )
        records = analyze_mlkem_keygen(source)
        locations = [
            (record["line"], record["column"])
            for record in records
        ]
        self.assertEqual(len(locations), len(set(locations)))

    def test_analysis_does_not_claim_compliance_or_expose_sensitive_values(self):
        records = analyze_mlkem_keygen(
            "import mlkem\n"
            'keypair = mlkem.keygen(parameter_set="ML-KEM-1024")\n'
        )
        record = records[0]
        self.assertEqual(record["fips203_assessment"], "not_assessed")
        self.assertIn("does not assess", record["evidence"].lower())
        serialized = repr(record)
        self.assertNotIn("secret_key_material", serialized)

    def test_high_level_argument_descriptions_redact_numeric_material(self):
        source = (
            "from mlkem import KeyGen as keygen\n"
            "result = keygen(987654321, parameter_set='ML-KEM-512')\n"
        )
        record = analyze_mlkem_keygen(source)[0]
        self.assertEqual(record["arguments"][0]["value_kind"], "literal")
        self.assertEqual(record["arguments"][0]["value_type"], "int")
        self.assertNotIn("987654321", repr(record))
        self.assertNotIn("value", record["arguments"][0])

    def test_analysis_functions_share_core_record_fields(self):
        source = (
            "import mlkem\n"
            "import mlkem.k_pke as pke\n"
            "import mlkem.polynomial as poly\n"
            'keypair = mlkem.keygen(parameter_set="ML-KEM-512")\n'
            "ciphertext, encapsulated_secret = mlkem.encaps(public_key)\n"
            "shared_secret = mlkem.decaps(private_key, ciphertext)\n"
            "keys = pke.keygen(seed)\n"
            "encrypted = pke.encrypt(message, public_key, coins)\n"
            "decrypted = pke.decrypt(ciphertext, private_key)\n"
            "transformed = poly.ntt(poly_value)\n"
        )
        records = (
            analyze_mlkem_keygen(source)
            + analyze_mlkem_encaps(source)
            + analyze_mlkem_decaps(source)
            + analyze_kpke_operations(source)
            + analyze_mlkem_polynomial_operations(source)
        )
        required_fields = {
            "operation",
            "category",
            "component",
            "status",
            "parameter_set",
            "parameter_set_status",
            "api",
            "source_api",
            "line",
            "column",
            "arguments",
            "assigned_results",
            "returned_directly",
            "requirement_ids",
            "fips203_assessment",
            "evidence",
        }
        self.assertGreaterEqual(len(records), 7)
        for record in records:
            with self.subTest(operation=record["operation"]):
                self.assertTrue(required_fields.issubset(record))
                self.assertGreater(record["line"], 0)
                self.assertGreater(record["column"], 0)
                self.assertEqual(
                    record["fips203_assessment"],
                    "not_assessed",
                )

    def test_source_lines_and_columns_point_to_the_call_expression(self):
        source = (
            "import mlkem\n"
            "import mlkem.k_pke as pke\n"
            "import mlkem.polynomial as poly\n"
            "keypair = mlkem.keygen()\n"
            "ciphertext = mlkem.encaps(public_key)\n"
            "secret = mlkem.decaps(private_key, ciphertext)\n"
            "keys = pke.keygen(seed)\n"
            "transformed = poly.ntt(value)\n"
        )
        records = (
            analyze_mlkem_keygen(source)
            + analyze_mlkem_encaps(source)
            + analyze_mlkem_decaps(source)
            + analyze_kpke_operations(source)
            + analyze_mlkem_polynomial_operations(source)
        )
        for record in records:
            line = source.splitlines()[record["line"] - 1]
            with self.subTest(operation=record["operation"]):
                self.assertEqual(
                    record["column"],
                    line.index(record["source_api"]) + 1,
                )

    def test_all_analysis_requirement_ids_resolve_through_catalogue_and_mapping(self):
        try:
            from .fips203_mapping import FIPS203_MAPPINGS, get_mappings_by_operation
            from .fips203_requirements import FIPS203_REQUIREMENTS
        except ImportError:
            from fips203_mapping import FIPS203_MAPPINGS, get_mappings_by_operation
            from fips203_requirements import FIPS203_REQUIREMENTS

        source = (
            "import mlkem\n"
            "import mlkem.k_pke as pke\n"
            "import mlkem.polynomial as poly\n"
            'keypair = mlkem.keygen(parameter_set="ML-KEM-512")\n'
            'ciphertext, encapsulated_secret = mlkem.encaps(public_key, '
            'parameter_set="ML-KEM-768")\n'
            'shared_secret = mlkem.decaps(private_key, ciphertext, '
            'parameter_set="ML-KEM-1024")\n'
            "keys = pke.keygen(seed)\n"
            "encrypted = pke.encrypt(message, public_key, coins)\n"
            "decrypted = pke.decrypt(ciphertext, private_key)\n"
            "transformed = poly.ntt(poly_value)\n"
            "encoded = poly.byte_encode(poly_value)\n"
        )
        records = (
            analyze_mlkem_keygen(source)
            + analyze_mlkem_encaps(source)
            + analyze_mlkem_decaps(source)
            + analyze_kpke_operations(source)
            + analyze_mlkem_polynomial_operations(source)
        )
        catalogue_ids = {
            requirement["id"]
            for requirement in FIPS203_REQUIREMENTS
        }
        mapped_ids = {
            mapping["requirement_id"]
            for mapping in FIPS203_MAPPINGS
        }
        for record in records:
            for requirement_id in record["requirement_ids"]:
                with self.subTest(
                    operation=record["operation"],
                    requirement_id=requirement_id,
                ):
                    self.assertIn(requirement_id, catalogue_ids)
                    self.assertIn(requirement_id, mapped_ids)

        for operation in (
            "K-PKE.KeyGen",
            "K-PKE.Encrypt",
            "K-PKE.Decrypt",
        ):
            record = next(
                item for item in records
                if item["operation"] == operation
            )
            expected = [
                mapping["requirement_id"]
                for mapping in get_mappings_by_operation(operation)
            ]
            self.assertEqual(record["requirement_ids"], expected)

        arithmetic = next(
            item for item in records
            if item["category"] == "ntt"
        )
        encoding = next(
            item for item in records
            if item["category"] == "polynomial_encoding"
        )
        self.assertEqual(arithmetic["requirement_ids"], ["F203-NTT-001"])
        self.assertEqual(encoding["requirement_ids"], ["F203-VAL-001"])

    def test_nested_high_level_calls_are_not_reported_as_direct_outputs(self):
        source = (
            "import mlkem\n"
            "def wrap(value):\n"
            "    return value\n"
            "keypair = wrap(mlkem.keygen())\n"
            "encapsulation = wrap(mlkem.encaps(public_key))\n"
            "shared_secret = wrap(mlkem.decaps(private_key, ciphertext))\n"
        )
        keygen = analyze_mlkem_keygen(source)[0]
        encaps = analyze_mlkem_encaps(source)[0]
        decaps = analyze_mlkem_decaps(source)[0]
        for record in (keygen, encaps, decaps):
            self.assertEqual(record["assigned_results"], [])
            self.assertFalse(record["returned_directly"])

    def test_nested_kpke_and_primitive_calls_are_not_direct_results(self):
        source = (
            "import mlkem.k_pke as pke\n"
            "import mlkem.polynomial as poly\n"
            "def wrap(value):\n"
            "    return value\n"
            "keys = wrap(pke.keygen(seed))\n"
            "sum_poly = wrap(poly.poly_add(left, right))\n"
        )
        kpke = analyze_kpke_operations(source)[0]
        polynomial = analyze_mlkem_polynomial_operations(source)[0]
        self.assertEqual(kpke["assigned_results"], [])
        self.assertFalse(kpke["returned_directly"])
        self.assertEqual(polynomial["assigned_results"], [])
        self.assertFalse(polynomial["returned_directly"])

    def test_high_level_keyword_names_do_not_get_overwritten_by_values(self):
        source = (
            "from mlkem import KeyGen as generate\n"
            "keypair = generate(seed=seed_variable)\n"
        )
        arguments = analyze_mlkem_keygen(source)[0]["arguments"]
        self.assertEqual(arguments[0]["kind"], "keyword")
        self.assertEqual(arguments[0]["name"], "seed")
        self.assertEqual(arguments[0]["value_name"], "seed_variable")

    def test_direct_encaps_recognition_and_public_key_input(self):
        source = (
            "import mlkem\n"
            'encapsulation = mlkem.encaps(public_key, parameter_set="ML-KEM-768")\n'
        )
        records = analyze_mlkem_encaps(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["operation"], "ML-KEM.Encaps")
        self.assertEqual(record["component"], "KEM")
        self.assertEqual(record["line"], 2)
        self.assertEqual(record["parameter_set"], "ML-KEM-768")
        self.assertEqual(record["public_key_input"]["status"], "resolved")
        self.assertEqual(record["public_key_input"]["name"], "public_key")

    def test_encaps_import_alias_and_keyword_public_key(self):
        source = (
            "from mlkem import Encaps as envelope\n"
            'result = envelope(encapsulation_key=ek, parameter_set="ML-KEM-512")\n'
        )
        records = analyze_mlkem_encaps(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertIn("envelope", record["source_api"])
        self.assertEqual(record["parameter_set"], "ML-KEM-512")
        self.assertEqual(record["public_key_input"]["name"], "ek")

    def test_encaps_all_parameter_sets_and_requirement_mapping(self):
        source = (
            "import mlkem\n"
            'a = mlkem.encaps(public_key_a, parameter_set="ML-KEM-512")\n'
            'b = mlkem.encaps(public_key_b, parameter_set="ML-KEM-768")\n'
            'c = mlkem.encaps(public_key_c, parameter_set="ML-KEM-1024")\n'
        )
        records = analyze_mlkem_encaps(source)
        self.assertEqual(
            [record["parameter_set"] for record in records],
            ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
        )
        for record in records:
            self.assertTrue({
                "F203-PSET-001",
                "F203-ENC-001",
                "F203-ENC-002",
                "F203-RNG-001",
                "F203-KPKE-002",
                "F203-SS-001",
            }.issubset(set(record["requirement_ids"])))
        self.assertIn("F203-PSET-512", records[0]["requirement_ids"])
        self.assertIn("F203-PSET-768", records[1]["requirement_ids"])
        self.assertIn("F203-PSET-1024", records[2]["requirement_ids"])

    def test_encaps_assigned_ciphertext_and_shared_secret_outputs(self):
        source = (
            "import mlkem\n"
            'ciphertext, shared_secret = mlkem.encaps(public_key)\n'
        )
        records = analyze_mlkem_encaps(source)
        record = records[0]
        self.assertEqual(
            record["assigned_results"],
            ["ciphertext", "shared_secret"],
        )
        self.assertEqual(record["result_roles"]["ciphertext"], "ciphertext")
        self.assertEqual(
            record["result_roles"]["shared_secret"],
            "shared_secret",
        )

    def test_encaps_direct_return_is_recorded_safely(self):
        source = (
            "from mlkem import encapsulate\n"
            "def envelope(public_key):\n"
            "    return encapsulate(public_key)\n"
        )
        records = analyze_mlkem_encaps(source)
        self.assertEqual(len(records), 1)
        self.assertTrue(records[0]["returned_directly"])
        serialized = repr(records[0])
        self.assertNotIn("public_key_material", serialized)
        self.assertNotIn("shared_secret_material", serialized)

    def test_dynamic_encaps_inputs_and_parameters_are_unknown(self):
        source = (
            "import mlkem\n"
            "result = mlkem.encaps(configured_key, parameter_set=configured_set)\n"
        )
        records = analyze_mlkem_encaps(source)
        record = records[0]
        self.assertIsNone(record["parameter_set"])
        self.assertEqual(record["parameter_set_status"], "unknown")
        self.assertIn("dynamically unresolved", record["evidence"])
        self.assertEqual(record["public_key_input"]["status"], "resolved")
        self.assertEqual(record["public_key_input"]["name"], "configured_key")

    def test_unrelated_encapsulate_function_is_not_recognized(self):
        source = (
            "def encapsulate(data):\n"
            "    return data\n"
            'result = encapsulate("ML-KEM-768")\n'
        )
        self.assertEqual(analyze_mlkem_encaps(source), [])

    def test_encaps_records_have_no_duplicate_locations(self):
        source = (
            "import mlkem as kem\n"
            'a = kem.encaps(public_key_a, parameter_set="ML-KEM-512")\n'
            'b = kem.encaps(public_key_b, parameter_set="ML-KEM-768")\n'
        )
        records = analyze_mlkem_encaps(source)
        locations = [
            (record["line"], record["column"])
            for record in records
        ]
        self.assertEqual(len(locations), len(set(locations)))

    def test_encaps_requirement_ids_exist_in_catalogue(self):
        try:
            from .fips203_requirements import get_requirement
        except ImportError:
            from fips203_requirements import get_requirement

        records = analyze_mlkem_encaps(
            'import mlkem\n'
            'result = mlkem.encaps(public_key, parameter_set="ML-KEM-768")\n'
        )
        for requirement_id in records[0]["requirement_ids"]:
            self.assertIsNotNone(get_requirement(requirement_id))

    def test_keygen_regression_after_encaps_extension(self):
        records = analyze_mlkem_keygen(
            'import mlkem\n'
            'keypair = mlkem.keygen(parameter_set="ML-KEM-512")\n'
        )
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["operation"], "ML-KEM.KeyGen")
        self.assertEqual(records[0]["parameter_set"], "ML-KEM-512")

    def test_direct_decaps_recognition_and_inputs(self):
        source = (
            "import mlkem\n"
            'shared_secret = mlkem.decaps(private_key, ciphertext, parameter_set="ML-KEM-768")\n'
        )
        records = analyze_mlkem_decaps(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["operation"], "ML-KEM.Decaps")
        self.assertEqual(record["component"], "KEM")
        self.assertEqual(record["line"], 2)
        self.assertEqual(record["parameter_set"], "ML-KEM-768")
        self.assertEqual(record["private_key_input"]["name"], "private_key")
        self.assertEqual(record["ciphertext_input"]["name"], "ciphertext")
        self.assertEqual(record["assigned_results"], ["shared_secret"])

    def test_decaps_import_alias_is_resolved(self):
        source = (
            "from mlkem import Decaps as open_secret\n"
            'result = open_secret(decapsulation_key=dk, ciphertext=ct, parameter_set="ML-KEM-512")\n'
        )
        records = analyze_mlkem_decaps(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertIn("open_secret", record["source_api"])
        self.assertEqual(record["parameter_set"], "ML-KEM-512")
        self.assertEqual(record["private_key_input"]["name"], "dk")
        self.assertEqual(record["ciphertext_input"]["name"], "ct")

    def test_decaps_all_parameter_sets_and_requirement_mapping(self):
        source = (
            "import mlkem\n"
            'a = mlkem.decaps(private_key_a, ciphertext_a, parameter_set="ML-KEM-512")\n'
            'b = mlkem.decaps(private_key_b, ciphertext_b, parameter_set="ML-KEM-768")\n'
            'c = mlkem.decaps(private_key_c, ciphertext_c, parameter_set="ML-KEM-1024")\n'
        )
        records = analyze_mlkem_decaps(source)
        self.assertEqual(
            [record["parameter_set"] for record in records],
            ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"],
        )
        for record in records:
            self.assertTrue({
                "F203-PSET-001",
                "F203-DEC-001",
                "F203-DEC-002",
                "F203-DEC-003",
                "F203-VAL-001",
                "F203-SS-001",
            }.issubset(set(record["requirement_ids"])))
        self.assertIn("F203-PSET-512", records[0]["requirement_ids"])
        self.assertIn("F203-PSET-768", records[1]["requirement_ids"])
        self.assertIn("F203-PSET-1024", records[2]["requirement_ids"])

    def test_decaps_assigned_and_direct_return_outputs(self):
        assigned_source = (
            "import mlkem\n"
            'shared_secret = mlkem.decaps(private_key, ciphertext)\n'
        )
        assigned = analyze_mlkem_decaps(assigned_source)
        self.assertEqual(assigned[0]["assigned_results"], ["shared_secret"])
        self.assertEqual(
            assigned[0]["result_roles"]["shared_secret"],
            "shared_secret",
        )

        return_source = (
            "from mlkem import Decaps\n"
            "def recover(private_key, ciphertext):\n"
            "    return Decaps(private_key, ciphertext)\n"
        )
        returned = analyze_mlkem_decaps(return_source)
        self.assertEqual(len(returned), 1)
        self.assertTrue(returned[0]["returned_directly"])
        self.assertEqual(returned[0]["assigned_results"], [])

    def test_dynamic_decaps_arguments_are_unknown(self):
        source = (
            "import mlkem\n"
            "result = mlkem.decaps(configured_private_key, configured_ciphertext, "
            "parameter_set=configured_set)\n"
        )
        records = analyze_mlkem_decaps(source)
        record = records[0]
        self.assertIsNone(record["parameter_set"])
        self.assertEqual(record["parameter_set_status"], "unknown")
        self.assertEqual(
            record["private_key_input"]["name"],
            "configured_private_key",
        )
        self.assertEqual(
            record["ciphertext_input"]["name"],
            "configured_ciphertext",
        )
        self.assertIn("dynamically unresolved", record["evidence"])

    def test_missing_decaps_arguments_are_explicit_unknown(self):
        records = analyze_mlkem_decaps(
            "import mlkem\n"
            "result = mlkem.decaps()\n"
        )
        record = records[0]
        self.assertEqual(record["private_key_input"]["status"], "unknown")
        self.assertEqual(record["private_key_input"]["kind"], "missing")
        self.assertEqual(record["ciphertext_input"]["status"], "unknown")
        self.assertEqual(record["ciphertext_input"]["kind"], "missing")

    def test_unrelated_decaps_functions_are_not_recognized(self):
        source = (
            "def decaps(data):\n"
            "    return data\n"
            "def decapsulate(private_key, ciphertext):\n"
            "    return ciphertext\n"
            'a = decaps("ML-KEM-768")\n'
            "b = decapsulate(private_key, ciphertext)\n"
        )
        self.assertEqual(analyze_mlkem_decaps(source), [])

    def test_decaps_records_have_no_duplicate_locations(self):
        source = (
            "import mlkem as kem\n"
            'a = kem.decaps(private_key_a, ciphertext_a, parameter_set="ML-KEM-512")\n'
            'b = kem.decaps(private_key_b, ciphertext_b, parameter_set="ML-KEM-768")\n'
        )
        records = analyze_mlkem_decaps(source)
        locations = [
            (record["line"], record["column"])
            for record in records
        ]
        self.assertEqual(len(locations), len(set(locations)))

    def test_decaps_requirement_ids_exist_in_catalogue(self):
        try:
            from .fips203_requirements import get_requirement
        except ImportError:
            from fips203_requirements import get_requirement

        records = analyze_mlkem_decaps(
            'import mlkem\n'
            'result = mlkem.decaps(private_key, ciphertext, parameter_set="ML-KEM-768")\n'
        )
        for requirement_id in records[0]["requirement_ids"]:
            self.assertIsNotNone(get_requirement(requirement_id))

    def test_decaps_is_distinct_from_internal_kpke_decrypt(self):
        records = analyze_mlkem_decaps(
            'import mlkem\n'
            'result = mlkem.decaps(private_key, ciphertext)\n'
        )
        record = records[0]
        self.assertEqual(record["operation"], "ML-KEM.Decaps")
        self.assertEqual(record["component"], "KEM")
        self.assertIn("ML-KEM.Decaps", record["evidence"])
        self.assertIn("K-PKE.Decrypt", record["evidence"])

    def test_decaps_does_not_expose_key_or_ciphertext_material(self):
        records = analyze_mlkem_decaps(
            'import mlkem\n'
            'shared_secret = mlkem.decaps(private_key, ciphertext, parameter_set="ML-KEM-1024")\n'
        )
        serialized = repr(records[0])
        self.assertNotIn("private_key_material", serialized)
        self.assertNotIn("ciphertext_material", serialized)
        self.assertNotIn("shared_secret_material", serialized)
        self.assertEqual(records[0]["fips203_assessment"], "not_assessed")

    def test_keygen_and_encaps_regression_after_decaps_extension(self):
        keygen = analyze_mlkem_keygen(
            'import mlkem\n'
            'keypair = mlkem.keygen(parameter_set="ML-KEM-512")\n'
        )
        encaps = analyze_mlkem_encaps(
            'import mlkem\n'
            'ciphertext, secret = mlkem.encaps(public_key, parameter_set="ML-KEM-768")\n'
        )
        self.assertEqual(keygen[0]["operation"], "ML-KEM.KeyGen")
        self.assertEqual(encaps[0]["operation"], "ML-KEM.Encaps")

    def test_kpke_keygen_encrypt_and_decrypt_calls_are_recognized(self):
        source = (
            "import mlkem.internal.k_pke as pke\n"
            'kpke_keys = pke.keygen(parameter_set="ML-KEM-768")\n'
            "encrypted = pke.encrypt(message, public_key, coins)\n"
            "decrypted = pke.decrypt(ciphertext, private_key)\n"
        )
        records = analyze_kpke_operations(source)
        self.assertEqual(
            [record["operation"] for record in records],
            ["K-PKE.KeyGen", "K-PKE.Encrypt", "K-PKE.Decrypt"],
        )
        self.assertEqual(
            [record["line"] for record in records],
            [2, 3, 4],
        )
        self.assertTrue(all(
            record["component"] == "K-PKE"
            and record["status"] == "recognized_k_pke_operation"
            and record["fips203_assessment"] == "not_assessed"
            for record in records
        ))

    def test_kpke_imported_function_and_module_aliases(self):
        source = (
            "from mlkem.k_pke import Encrypt as pke_encrypt\n"
            "from mlkem import K_PKE as internal\n"
            "encrypted = pke_encrypt(message, public_key, coins)\n"
            "decrypted = internal.Decrypt(ciphertext, private_key)\n"
        )
        records = analyze_kpke_operations(source)
        self.assertEqual(
            [record["operation"] for record in records],
            ["K-PKE.Encrypt", "K-PKE.Decrypt"],
        )
        self.assertEqual(records[0]["source_api"], "pke_encrypt")
        self.assertEqual(records[1]["source_api"], "internal.Decrypt")

    def test_kpke_parameter_set_context_is_resolved_when_static(self):
        source = (
            "import mlkem.k_pke as pke\n"
            'selected = "ML-KEM-512"\n'
            "keys = pke.keygen(parameter_set=selected)\n"
            "encrypted = pke.encrypt(message, public_key, "
            'parameter_set="ML-KEM-1024")\n'
        )
        records = analyze_kpke_operations(source)
        self.assertEqual(
            [record["parameter_set"] for record in records],
            ["ML-KEM-512", "ML-KEM-1024"],
        )
        self.assertEqual(
            [record["parameter_set_status"] for record in records],
            ["resolved", "resolved"],
        )

    def test_kpke_parameter_set_resolution_respects_lexical_scope(self):
        source = (
            "import mlkem.k_pke as pke\n"
            'parameter_set = "ML-KEM-512"\n'
            "def helper():\n"
            '    parameter_set = "ML-KEM-1024"\n'
            "    return pke.keygen(parameter_set=parameter_set)\n"
            "keys = pke.keygen(parameter_set=parameter_set)\n"
        )
        records = analyze_kpke_operations(source)
        self.assertEqual(
            [record["parameter_set"] for record in records],
            ["ML-KEM-1024", "ML-KEM-512"],
        )

    def test_kpke_argument_extraction_is_redacted_and_preserves_shape(self):
        source = (
            "from mlkem.k_pke import encrypt\n"
            "result = encrypt(message=b'secret-plaintext', "
            "public_key=b'secret-key', coins=seed_value)\n"
        )
        record = analyze_kpke_operations(source)[0]
        arguments = record["arguments"]
        self.assertEqual(
            [item["kind"] for item in arguments],
            ["keyword", "keyword", "keyword"],
        )
        self.assertEqual(
            [item["name"] for item in arguments],
            ["message", "public_key", "coins"],
        )
        self.assertTrue(all("value" not in item for item in arguments))
        self.assertNotIn("secret-plaintext", repr(record))
        self.assertNotIn("secret-key", repr(record))

    def test_kpke_dynamic_parameter_and_argument_states_are_explicit(self):
        source = (
            "from mlkem.internal.k_pke import decrypt\n"
            "result = decrypt(ciphertext=runtime_ciphertext, "
            "private_key=runtime_private_key, "
            "parameter_set=configured_parameter)\n"
        )
        record = analyze_kpke_operations(source)[0]
        self.assertIsNone(record["parameter_set"])
        self.assertEqual(record["parameter_set_status"], "unknown")
        self.assertEqual(record["arguments"][0]["value_kind"], "name")
        self.assertIn("unresolved parameter-set context", record["evidence"])

    def test_unrelated_functions_with_generic_names_are_not_kpke(self):
        source = (
            "def keygen(seed):\n"
            "    return seed\n"
            "def encrypt(message, key):\n"
            "    return message\n"
            "def decrypt(ciphertext, key):\n"
            "    return ciphertext\n"
            "keys = keygen(seed)\n"
            "ciphertext = encrypt(message, key)\n"
            "plaintext = decrypt(ciphertext, key)\n"
        )
        self.assertEqual(analyze_kpke_operations(source), [])

    def test_kpke_operation_ids_match_existing_mapping_and_catalogue(self):
        try:
            from .fips203_mapping import get_mappings_by_operation
            from .fips203_requirements import get_requirement
        except ImportError:
            from fips203_mapping import get_mappings_by_operation
            from fips203_requirements import get_requirement

        source = (
            "import mlkem.k_pke as pke\n"
            "keys = pke.keygen(seed)\n"
            "ciphertext = pke.encrypt(message, public_key, coins)\n"
            "plaintext = pke.decrypt(ciphertext, private_key)\n"
        )
        for record in analyze_kpke_operations(source):
            expected_ids = [
                mapping["requirement_id"]
                for mapping in get_mappings_by_operation(record["operation"])
            ]
            self.assertEqual(record["requirement_ids"], expected_ids)
            for requirement_id in record["requirement_ids"]:
                self.assertIsNotNone(get_requirement(requirement_id))

    def test_kpke_calls_are_distinct_from_high_level_mlkem_operations(self):
        source = (
            "import mlkem\n"
            "import mlkem.internal.k_pke as pke\n"
            "keypair = mlkem.keygen(seed)\n"
            "encapsulation = mlkem.encaps(public_key)\n"
            "secret = mlkem.decaps(private_key, ciphertext)\n"
            "keys = pke.keygen(seed)\n"
            "encrypted = pke.encrypt(message, public_key, coins)\n"
            "decrypted = pke.decrypt(ciphertext, private_key)\n"
        )
        records = analyze_kpke_operations(source)
        self.assertEqual(
            [record["operation"] for record in records],
            ["K-PKE.KeyGen", "K-PKE.Encrypt", "K-PKE.Decrypt"],
        )

    def test_kpke_records_do_not_duplicate_source_locations(self):
        records = analyze_kpke_operations(
            "import mlkem.k_pke as pke\n"
            "keys = pke.keygen(seed)\n"
            "again = pke.keygen(other_seed)\n"
        )
        locations = [
            (record["line"], record["column"])
            for record in records
        ]
        self.assertEqual(len(locations), len(set(locations)))

    def test_kpke_outputs_and_evidence_do_not_expose_values(self):
        source = (
            "from mlkem.k_pke import decrypt\n"
            "def recover(ciphertext, private_key):\n"
            "    return decrypt(ciphertext, private_key)\n"
        )
        record = analyze_kpke_operations(source)[0]
        self.assertTrue(record["returned_directly"])
        self.assertIn("K-PKE.Decrypt", record["evidence"])
        self.assertNotIn("secret plaintext", repr(record))
        self.assertEqual(record["fips203_assessment"], "not_assessed")

    def test_all_high_level_operations_regress_after_kpke_extension(self):
        source = (
            "import mlkem\n"
            'keypair = mlkem.keygen(parameter_set="ML-KEM-512")\n'
            'ciphertext, encapsulated_secret = mlkem.encaps(public_key, '
            'parameter_set="ML-KEM-768")\n'
            'shared_secret = mlkem.decaps(private_key, ciphertext, '
            'parameter_set="ML-KEM-1024")\n'
        )
        self.assertEqual(
            analyze_mlkem_keygen(source)[0]["operation"],
            "ML-KEM.KeyGen",
        )
        self.assertEqual(
            analyze_mlkem_encaps(source)[0]["operation"],
            "ML-KEM.Encaps",
        )
        self.assertEqual(
            analyze_mlkem_decaps(source)[0]["operation"],
            "ML-KEM.Decaps",
        )

    def test_forward_and_inverse_ntt_operations_are_recognized(self):
        source = (
            "import mlkem.transforms as transforms\n"
            "forward = transforms.ntt(poly)\n"
            "inverse = transforms.inv_ntt(forward)\n"
        )
        records = analyze_mlkem_polynomial_operations(source)
        self.assertEqual(
            [record["category"] for record in records],
            ["ntt", "ntt"],
        )
        self.assertEqual(
            [record["operation"] for record in records],
            ["forward", "inverse"],
        )
        self.assertEqual(
            [record["component"] for record in records],
            ["ML-KEM", "ML-KEM"],
        )

    def test_ntt_import_aliases_and_parameter_set_context(self):
        source = (
            "from mlkem.k_pke.ntt import inverse_ntt as undo_transform\n"
            'result = undo_transform(poly, parameter_set="ML-KEM-1024")\n'
        )
        records = analyze_mlkem_polynomial_operations(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["operation"], "inverse")
        self.assertEqual(record["component"], "K-PKE")
        self.assertEqual(record["parameter_set"], "ML-KEM-1024")
        self.assertEqual(record["source_api"], "undo_transform")

    def test_polynomial_arithmetic_categories_are_recognized(self):
        source = (
            "import mlkem.polynomial as poly\n"
            "sum_poly = poly.poly_add(left, right)\n"
            "difference = poly.poly_sub(left, right)\n"
            "product = poly.poly_mul(left, right)\n"
            "reduced = poly.barrett_reduce(product)\n"
        )
        records = analyze_mlkem_polynomial_operations(source)
        self.assertEqual(
            [record["category"] for record in records],
            [
                "polynomial_addition",
                "polynomial_subtraction",
                "polynomial_multiplication",
                "polynomial_reduction",
            ],
        )
        self.assertTrue(all(
            record["component"] == "ML-KEM"
            for record in records
        ))

    def test_polynomial_encoding_and_decoding_are_recognized(self):
        source = (
            "from mlkem.k_pke.encoding import ByteEncode as encode_poly\n"
            "from mlkem.k_pke.encoding import ByteDecode as decode_poly\n"
            "encoded = encode_poly(poly)\n"
            "decoded = decode_poly(encoded)\n"
        )
        records = analyze_mlkem_polynomial_operations(source)
        self.assertEqual(
            [record["category"] for record in records],
            ["polynomial_encoding", "polynomial_decoding"],
        )
        self.assertTrue(all(
            record["component"] == "K-PKE"
            for record in records
        ))

    def test_polynomial_parameter_alias_and_dynamic_arguments(self):
        source = (
            "import mlkem.polynomial as poly\n"
            'parameter = "ML-KEM-768"\n'
            "result = poly.multiply_poly(dynamic_left, dynamic_right, "
            "parameter_set=parameter)\n"
        )
        records = analyze_mlkem_polynomial_operations(source)
        self.assertEqual(len(records), 1)
        record = records[0]
        self.assertEqual(record["parameter_set"], "ML-KEM-768")
        self.assertEqual(record["parameter_set_status"], "resolved")
        self.assertTrue(all(
            argument["value_kind"] == "name"
            for argument in record["arguments"]
        ))
        self.assertEqual(record["assigned_results"], ["result"])

    def test_unresolved_parameter_set_and_expression_are_explicit(self):
        source = (
            "import mlkem.polynomial as poly\n"
            "result = poly.poly_add(left_expression(), right_expression(), "
            "parameter_set=runtime_configuration)\n"
        )
        records = analyze_mlkem_polynomial_operations(source)
        record = records[0]
        self.assertIsNone(record["parameter_set"])
        self.assertEqual(record["parameter_set_status"], "unknown")
        self.assertTrue(all(
            argument["value_kind"] == "call"
            for argument in record["arguments"][:2]
        ))

    def test_generic_and_unrelated_primitive_names_are_not_recognized(self):
        source = (
            "from unrelated_math import ntt, poly_add, multiply\n"
            "def inverse_ntt(values):\n"
            "    return values\n"
            "a = ntt(values)\n"
            "b = poly_add(left, right)\n"
            "c = multiply(left, right)\n"
            "d = inverse_ntt(values)\n"
        )
        self.assertEqual(
            analyze_mlkem_polynomial_operations(source),
            [],
        )

    def test_primitive_requirement_ids_exist_in_catalogue_and_mapping(self):
        try:
            from .fips203_mapping import get_mappings_by_operation
            from .fips203_requirements import get_requirement
        except ImportError:
            from fips203_mapping import get_mappings_by_operation
            from fips203_requirements import get_requirement

        source = (
            "import mlkem.k_pke.ntt as ntt\n"
            "import mlkem.k_pke.encoding as encoding\n"
            "value = ntt.ntt(poly)\n"
            "encoded = encoding.byte_encode(poly)\n"
        )
        records = analyze_mlkem_polynomial_operations(source)
        valid_mapping_ids = {
            mapping["requirement_id"]
            for operation in (
                "Polynomial arithmetic and NTT",
                "Parameter-set selection and validation",
                "K-PKE.Decrypt",
            )
            for mapping in get_mappings_by_operation(operation)
        }
        for record in records:
            for requirement_id in record["requirement_ids"]:
                self.assertIsNotNone(get_requirement(requirement_id))
                self.assertIn(requirement_id, valid_mapping_ids)

    def test_encoding_maps_only_to_existing_encoding_validation_requirement(self):
        records = analyze_mlkem_polynomial_operations(
            "from mlkem.k_pke.encoding import byte_decode\n"
            "poly = byte_decode(encoded)\n"
        )
        self.assertEqual(records[0]["category"], "polynomial_decoding")
        self.assertEqual(records[0]["requirement_ids"], ["F203-VAL-001"])

    def test_primitive_records_have_no_duplicate_locations(self):
        source = (
            "import mlkem.polynomial as poly\n"
            "a = poly.poly_add(left, right)\n"
            "b = poly.poly_add(other_left, other_right)\n"
        )
        records = analyze_mlkem_polynomial_operations(source)
        locations = [
            (record["line"], record["column"])
            for record in records
        ]
        self.assertEqual(len(locations), len(set(locations)))

    def test_primitive_records_omit_literal_material_and_do_not_claim_compliance(self):
        source = (
            "from mlkem.k_pke.polynomial import polynomial_multiply\n"
            "product = polynomial_multiply(b'secret-key-bytes', b'plaintext')\n"
        )
        record = analyze_mlkem_polynomial_operations(source)[0]
        self.assertNotIn("secret-key-bytes", repr(record))
        self.assertNotIn("plaintext", repr(record))
        self.assertEqual(record["fips203_assessment"], "not_assessed")
        self.assertIn("does not establish", record["evidence"])

    def test_kpke_and_high_level_operation_regressions_after_primitive_analysis(self):
        source = (
            "import mlkem\n"
            "import mlkem.k_pke as pke\n"
            "import mlkem.polynomial as poly\n"
            "keys = pke.keygen(seed)\n"
            "encrypted = pke.encrypt(message, public_key, coins)\n"
            "decrypted = pke.decrypt(ciphertext, private_key)\n"
            'keypair = mlkem.keygen(parameter_set="ML-KEM-512")\n'
            'encapsulation = mlkem.encaps(public_key, parameter_set="ML-KEM-768")\n'
            'secret = mlkem.decaps(private_key, ciphertext, parameter_set="ML-KEM-1024")\n'
            "transformed = poly.ntt(poly_value)\n"
        )
        self.assertEqual(
            [record["operation"] for record in analyze_kpke_operations(source)],
            ["K-PKE.KeyGen", "K-PKE.Encrypt", "K-PKE.Decrypt"],
        )
        self.assertEqual(
            analyze_mlkem_keygen(source)[0]["operation"],
            "ML-KEM.KeyGen",
        )
        self.assertEqual(
            analyze_mlkem_encaps(source)[0]["operation"],
            "ML-KEM.Encaps",
        )
        self.assertEqual(
            analyze_mlkem_decaps(source)[0]["operation"],
            "ML-KEM.Decaps",
        )
        self.assertEqual(
            analyze_mlkem_polynomial_operations(source)[0]["category"],
            "ntt",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
