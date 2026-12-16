import unittest

try:
    from .mlkem_scanner import scan_mlkem_code
except ImportError:
    from mlkem_scanner import scan_mlkem_code


class MLKEMScannerTests(unittest.TestCase):
    def scan(self, source_code):
        return scan_mlkem_code(source_code)

    def test_recognizes_operations_in_mlkem_module_alias(self):
        source_code = '''
import ml_kem as kem
keypair = kem.KeyGen("ML-KEM-768")
encapsulation = kem.encaps(keypair.public_key, parameter_set="ML-KEM-768")
secret = kem.decaps(keypair.private_key, encapsulation.ciphertext)
'''
        findings = self.scan(source_code)
        self.assertEqual(
            [finding["operation"] for finding in findings],
            ["KeyGen", "Encaps", "Decaps"],
        )
        self.assertEqual(
            [finding["parameter_set"] for finding in findings],
            ["ML-KEM-768", "ML-KEM-768", None],
        )
        self.assertEqual(
            [finding["line"] for finding in findings],
            [3, 4, 5],
        )

    def test_recognizes_imported_function_and_class_aliases(self):
        source_code = '''
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768 as KEM,
    encapsulate as wrap,
)
key = KEM.generate()
encapsulation = wrap(key.public_key)
'''
        findings = self.scan(source_code)
        self.assertEqual(
            [finding["operation"] for finding in findings],
            ["KeyGen", "Encaps"],
        )
        self.assertEqual(
            [finding["parameter_set"] for finding in findings],
            ["ML-KEM-768", None],
        )

    def test_recognizes_all_standard_parameter_set_identifiers(self):
        source_code = '''
import mlkem
first = mlkem.keygen(parameter_set="ML-KEM-512")
second = mlkem.keygen(param_set="ML-KEM-768")
third = mlkem.keygen(variant="ML-KEM-1024")
fourth = mlkem.keygen(parameter_set=ML_KEM_512)
selected_parameter_set = "ML-KEM-768"
fifth = mlkem.keygen(parameter_set=selected_parameter_set)
'''
        findings = self.scan(source_code)
        self.assertEqual(
            [finding["parameter_set"] for finding in findings],
            [
                "ML-KEM-512",
                "ML-KEM-768",
                "ML-KEM-1024",
                "ML-KEM-512",
                "ML-KEM-768",
            ],
        )

    def test_recognizes_imported_parameter_set_alias(self):
        source_code = '''
import mlkem
from mlkem import ML_KEM_1024 as PARAMETER
result = mlkem.keygen(PARAMETER)
'''
        findings = self.scan(source_code)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["parameter_set"], "ML-KEM-1024")

    def test_parameter_set_resolution_respects_scope_and_assignment_order(self):
        source_code = '''
import mlkem
parameter_set = "ML-KEM-512"
def helper():
    parameter_set = "ML-KEM-1024"
    return mlkem.keygen(parameter_set=parameter_set)
result = mlkem.keygen(parameter_set=parameter_set)
'''
        findings = self.scan(source_code)
        self.assertEqual(
            [finding["parameter_set"] for finding in findings],
            ["ML-KEM-1024", "ML-KEM-512"],
        )

    def test_reports_recognized_operation_with_dynamic_parameters_as_unknown(self):
        source_code = '''
from mlkem import KeyGen as generate
keypair = generate(configured_parameter_set)
'''
        findings = self.scan(source_code)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["operation"], "KeyGen")
        self.assertIsNone(findings[0]["parameter_set"])
        self.assertEqual(findings[0]["status"], "recognized_api_usage")

    def test_does_not_count_comments_strings_or_unused_imports(self):
        source_code = '''
from mlkem import KeyGen, Encaps, Decaps
# ML-KEM-768 KeyGen Encaps Decaps
documentation = "ML-KEM-512 and keygen/encaps/decaps are described here"
unrelated = "ML-KEM-1024"
'''
        self.assertEqual(self.scan(source_code), [])

    def test_does_not_count_unrelated_names_or_unsupported_modules(self):
        source_code = '''
from unrelated_package import KeyGen
from unrelated_package import MLKEM768
def keygen(data):
    return data
result = keygen("ML-KEM-768")
other = unrelated_package.encapsulate(value)
unrelated_key = MLKEM768.generate()
'''
        self.assertEqual(self.scan(source_code), [])

    def test_findings_carry_future_assessment_fields_without_claiming_compliance(self):
        findings = self.scan('''
import mlkem
result = mlkem.decaps(secret_key, ciphertext)
''')
        self.assertEqual(len(findings), 1)
        finding = findings[0]
        self.assertEqual(finding["rule_id"], "MLKEM001")
        self.assertEqual(finding["severity"], "INFO")
        self.assertEqual(finding["operation"], "Decaps")
        self.assertEqual(finding["fips203_assessment"], "not_assessed")
        self.assertEqual(finding["requirement_checks"], [])
        self.assertEqual(finding["line"], 3)
        self.assertGreater(finding["column"], 0)
        self.assertIn("does not assess", finding["evidence"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
