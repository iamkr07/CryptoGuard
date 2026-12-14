import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

try:
    from .project_scanner import format_project_report, scan_project
except ImportError:
    from project_scanner import format_project_report, scan_project


class ProjectScannerTests(unittest.TestCase):
    def scan_sample_project(self):
        with TemporaryDirectory() as temporary_directory:
            project_root = Path(temporary_directory)
            files = {
                "app.py": (
                    'password = "secret"\n'
                    "from Crypto.Cipher import AES\n"
                    "cipher = AES.new(key, AES.MODE_ECB)\n"
                ),
                "src/crypto.py": (
                    "from Crypto.Cipher import AES\n"
                    "cipher = AES.new(key, AES.MODE_ECB)\n"
                ),
                ".venv/ignored.py": 'password = "ignored"\n',
                "node_modules/ignored.py": 'password = "ignored"\n',
            }

            for relative_path, source in files.items():
                file_path = project_root / relative_path
                file_path.parent.mkdir(parents=True, exist_ok=True)
                file_path.write_text(source, encoding="utf-8")

            result = scan_project(project_root)
            report = format_project_report(result)

        return result, report

    def test_scans_exactly_two_python_files(self):
        result, _ = self.scan_sample_project()
        self.assertEqual(result["files_scanned"], 2)

    def test_detects_exactly_three_findings(self):
        result, _ = self.scan_sample_project()
        self.assertEqual(len(result["findings"]), 3)

    def test_findings_have_expected_relative_paths_and_counts(self):
        result, _ = self.scan_sample_project()
        findings_by_file = {}
        for finding in result["findings"]:
            findings_by_file.setdefault(finding["file"], []).append(finding)

        self.assertEqual(
            {
                path: len(findings)
                for path, findings in findings_by_file.items()
            },
            {"app.py": 2, "src/crypto.py": 1},
        )

    def test_excludes_venv_and_node_modules(self):
        result, _ = self.scan_sample_project()
        scanned_paths = {item["file"] for item in result["results"]}

        self.assertFalse(any(
            path.startswith((".venv/", "node_modules/"))
            for path in scanned_paths
        ))

    def test_combined_report_includes_file_and_project_results(self):
        result, report = self.scan_sample_project()

        self.assertTrue(
            all(
                marker in report
                for marker in (
                    "FILE: app.py",
                    "FILE: src/crypto.py",
                    "PROJECT-WIDE SUMMARY",
                    "Total findings : 3",
                )
            )
            and report.count("  Finding ") == 3
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
