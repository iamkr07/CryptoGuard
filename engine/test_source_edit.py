import hashlib
import tempfile
import unittest
from pathlib import Path

try:
    from .audit_engine import audit_code
    from .source_edit import generate_source_edits
except ImportError:
    from audit_engine import audit_code
    from source_edit import generate_source_edits


class SourceEditTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)

    def tearDown(self):
        self.temporary_directory.cleanup()

    def _findings(self, source, file_path="crypto.py"):
        return audit_code(source, file_path=file_path)["findings"]

    def _source_edit(self, source, file_path="crypto.py", findings=None):
        source_path = self.root / file_path
        source_path.parent.mkdir(parents=True, exist_ok=True)
        source_path.write_bytes(source.encode("utf-8"))
        current_findings = findings or self._findings(source, file_path)
        results = generate_source_edits(self.root, current_findings)
        index = next(
            index for index, finding in enumerate(current_findings)
            if finding.get("rule_id") == "CG008"
        )
        return current_findings[index], results[index]

    def test_getrandbits_edit_preserves_type_argument_and_source_hash(self):
        source = (
            "import random\n"
            "import secrets\n"
            "key = random.getrandbits(256)\n"
        )

        finding, result = self._source_edit(source)

        edit = result["source_edit"]
        self.assertIsNone(result["reason"])
        self.assertEqual(edit["rule_id"], "CG008")
        self.assertEqual(edit["file_path"], "crypto.py")
        self.assertEqual(edit["line"], finding["line"])
        self.assertEqual(edit["expected_text"], "key = random.getrandbits(256)")
        self.assertEqual(edit["replacement"], "key = secrets.randbits(256)")
        self.assertEqual(
            edit["original_sha256"],
            hashlib.sha256(source.encode("utf-8")).hexdigest(),
        )
        self.assertRegex(edit["proposal_id"], r"^cg008-[0-9a-f]{40}$")

    def test_rejects_randomness_apis_with_different_or_unproven_semantics(self):
        sources = (
            "import random\nimport secrets\nkey = random.random()\n",
            "import random\nimport secrets\nkey = random.randint(1, 256)\n",
            "import random\nimport secrets\nkey = random.choice(values)\n",
            "import random\nimport secrets\nkey = random.randrange(256)\n",
        )

        for source in sources:
            with self.subTest(source=source):
                _, result = self._source_edit(source)
                self.assertIsNone(result["source_edit"])
                self.assertIn("only random.getrandbits", result["reason"])

    def test_rejects_missing_or_aliased_standard_library_imports(self):
        sources = (
            "import random\nkey = random.getrandbits(256)\n",
            (
                "import random as rng\n"
                "import secrets\n"
                "key = rng.getrandbits(256)\n"
            ),
            (
                "from random import getrandbits\n"
                "import secrets\n"
                "key = getrandbits(256)\n"
            ),
        )

        for source in sources:
            with self.subTest(source=source):
                _, result = self._source_edit(source)
                self.assertIsNone(result["source_edit"])
                self.assertTrue(result["reason"])

    def test_rejects_shadowed_or_rebound_modules(self):
        sources = (
            (
                "import random\n"
                "import secrets\n"
                "secrets = custom_module\n"
                "key = random.getrandbits(256)\n"
            ),
            (
                "import random\n"
                "import secrets\n"
                "def make_key(random):\n"
                "    return random.getrandbits(256)\n"
                "key = random.getrandbits(256)\n"
            ),
        )

        for source in sources:
            with self.subTest(source=source):
                _, result = self._source_edit(source)
                self.assertIsNone(result["source_edit"])
                self.assertIn("shadowed or rebound", result["reason"])

        (self.root / "secrets.py").write_text("value = 1\n", encoding="utf-8")
        source = (
            "import random\n"
            "import secrets\n"
            "key = random.getrandbits(256)\n"
        )
        _, result = self._source_edit(source)
        self.assertIsNone(result["source_edit"])
        self.assertIn("shadow", result["reason"])

    def test_rejects_ambiguous_calls_and_duplicate_or_overlapping_findings(self):
        ambiguous_source = (
            "import random\n"
            "import secrets\n"
            "key = random.getrandbits(128) + random.getrandbits(128)\n"
        )
        findings = self._findings(ambiguous_source)
        (self.root / "crypto.py").write_text(
            ambiguous_source,
            encoding="utf-8",
        )
        results = generate_source_edits(self.root, findings)
        cg008_index = next(
            index for index, finding in enumerate(findings)
            if finding.get("rule_id") == "CG008"
        )
        self.assertEqual(
            sum(finding.get("rule_id") == "CG008" for finding in findings),
            1,
        )
        self.assertIsNone(results[cg008_index]["source_edit"])
        self.assertIn("exactly one", results[cg008_index]["reason"])

        source = (
            "import random\n"
            "import secrets\n"
            "key = random.getrandbits(256)\n"
        )
        finding = self._findings(source)[0]
        duplicate_findings = [finding, dict(finding)]
        (self.root / "crypto.py").write_text(source, encoding="utf-8")
        duplicate_results = generate_source_edits(self.root, duplicate_findings)
        self.assertIsNone(duplicate_results[0]["source_edit"])
        self.assertIn("Multiple findings", duplicate_results[0]["reason"])

        overlapping_findings = [
            finding,
            {
                **finding,
                "rule_id": "CG009",
                "title": "Another finding on the same line",
            },
        ]
        overlapping_results = generate_source_edits(
            self.root,
            overlapping_findings,
        )
        self.assertIsNone(overlapping_results[0]["source_edit"])
        self.assertIn("non-overlapping", overlapping_results[0]["reason"])

    def test_rejects_dynamic_bit_counts_and_non_module_scope_calls(self):
        sources = (
            (
                "import random\n"
                "import secrets\n"
                "key = random.getrandbits(bit_count)\n"
            ),
            (
                "import random\n"
                "import secrets\n"
                "def make_key():\n"
                "    key = random.getrandbits(256)\n"
            ),
        )

        for source in sources:
            with self.subTest(source=source):
                _, result = self._source_edit(source)
                self.assertIsNone(result["source_edit"])
                self.assertTrue(result["reason"])

    def test_rejects_secret_bearing_source_lines(self):
        source = (
            "import random\n"
            "import secrets\n"
            "key = random.getrandbits(256)  # api_key = 'never-copy-this'\n"
        )

        _, result = self._source_edit(source)

        self.assertIsNone(result["source_edit"])
        self.assertIn("string literals", result["reason"])
        self.assertNotIn("never-copy-this", repr(result))

    def test_rejects_fips_linked_randomness(self):
        source = (
            "import mlkem\n"
            "import random\n"
            "import secrets\n"
            "ciphertext, shared_secret = mlkem.encaps(\n"
            "    public_key, m=random.getrandbits(256)\n"
            ")\n"
        )

        findings = self._findings(source)
        (self.root / "crypto.py").write_text(source, encoding="utf-8")
        cg008_index = next(
            index for index, finding in enumerate(findings)
            if finding.get("rule_id") == "CG008"
        )
        result = generate_source_edits(self.root, findings)[cg008_index]

        self.assertTrue(findings[cg008_index]["fips203_requirement_ids"])
        self.assertIsNone(result["source_edit"])
        self.assertIn("FIPS 203-linked", result["reason"])

    def test_rejects_possible_mlkem_context_when_fips_metadata_is_missing(self):
        source = (
            "import random\n"
            "import secrets\n"
            "# ML-KEM handling is not statically identified here.\n"
            "key = random.getrandbits(256)\n"
        )

        finding, result = self._source_edit(source)

        self.assertFalse(finding["fips203_requirement_ids"])
        self.assertFalse(finding["fips203_references"])
        self.assertIsNone(result["source_edit"])
        self.assertIn("incomplete requirement metadata", result["reason"])

    def test_rejects_stale_findings_and_paths_outside_the_workspace(self):
        source = (
            "import random\n"
            "import secrets\n"
            "key = random.getrandbits(256)\n"
        )
        stale = self._findings(source)
        (self.root / "crypto.py").write_text(
            source.replace("random.getrandbits", "secrets.randbits"),
            encoding="utf-8",
        )
        stale_result = generate_source_edits(self.root, stale)
        stale_index = next(
            index for index, finding in enumerate(stale)
            if finding.get("rule_id") == "CG008"
        )
        self.assertIsNone(stale_result[stale_index]["source_edit"])
        self.assertIn("does not uniquely match", stale_result[stale_index]["reason"])

        outside = dict(stale[stale_index])
        outside["file_path"] = "../outside.py"
        (self.root / "crypto.py").write_text(source, encoding="utf-8")
        outside_result = generate_source_edits(self.root, [outside])
        self.assertIsNone(outside_result[0]["source_edit"])
        self.assertIn("outside the workspace", outside_result[0]["reason"])


if __name__ == "__main__":
    unittest.main()
