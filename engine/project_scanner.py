"""
CryptoGuard project-wide Python scanner.

Recursively scans Python files in a project by reusing scan_code()
and format_report() from scanner.py.
"""

import argparse
from collections import Counter
from pathlib import Path

try:
    from .scanner import format_report, scan_code
except ImportError:
    from scanner import format_report, scan_code


DEFAULT_EXCLUDED_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".idea",
    ".vscode",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "build",
    "dist",
    "site-packages",
    ".tox",
}


def iter_python_files(project_root, excluded_dirs=None):
    """Yield Python files recursively, skipping common generated folders."""
    root = Path(project_root).expanduser().resolve()

    if not root.exists():
        raise FileNotFoundError(f"Project path does not exist: {root}")

    if not root.is_dir():
        raise NotADirectoryError(f"Project path is not a directory: {root}")

    excluded = set(DEFAULT_EXCLUDED_DIRS)
    if excluded_dirs:
        excluded.update(excluded_dirs)

    for path in sorted(root.rglob("*.py")):
        relative = path.relative_to(root)

        if any(part in excluded for part in relative.parts[:-1]):
            continue

        # Ignore hidden/generated Python files and symlink targets.
        if any(part.startswith(".") for part in relative.parts):
            continue

        if path.is_file() and not path.is_symlink():
            yield path


def scan_project(project_root, excluded_dirs=None):
    """
    Scan every eligible .py file.

    Returns a dictionary containing the root, scanned file count,
    skipped file count, per-file findings, and flattened findings.
    """
    root = Path(project_root).expanduser().resolve()
    files = list(iter_python_files(root, excluded_dirs=excluded_dirs))

    results = []
    all_findings = []
    skipped_files = []

    for file_path in files:
        relative_path = file_path.relative_to(root).as_posix()

        try:
            source = file_path.read_text(
                encoding="utf-8",
                errors="replace",
            )
        except OSError as error:
            skipped_files.append({
                "file": relative_path,
                "error": str(error),
            })
            continue

        findings = scan_code(source)

        for finding in findings:
            finding["file"] = relative_path

        results.append({
            "file": relative_path,
            "findings": findings,
        })
        all_findings.extend(findings)

    return {
        "project_root": str(root),
        "files_discovered": len(files),
        "files_scanned": len(results),
        "files_skipped": skipped_files,
        "results": results,
        "findings": all_findings,
    }


def format_project_report(scan_result):
    """Build one readable report with per-file and project summaries."""
    separator = "=" * 72
    lines = [
        "",
        separator,
        "  CRYPTOGUARD PROJECT SCAN REPORT",
        separator,
        f"  Project       : {scan_result['project_root']}",
        f"  Files found   : {scan_result['files_discovered']}",
        f"  Files scanned : {scan_result['files_scanned']}",
        f"  Files skipped : {len(scan_result['files_skipped'])}",
    ]

    results = scan_result["results"]

    if not results:
        lines.extend(["", "  No Python files were scanned."])

    for result in results:
        lines.extend([
            "",
            separator,
            f"  FILE: {result['file']}",
            separator,
        ])

        file_findings = result["findings"]

        if file_findings:
            # The single-file formatter remains the sole finding formatter.
            lines.append(format_report(file_findings))
        else:
            lines.append("  No security findings detected in this file.")

    if scan_result["files_skipped"]:
        lines.extend(["", separator, "  FILES SKIPPED", separator])
        for item in scan_result["files_skipped"]:
            lines.append(f"  {item['file']}: {item['error']}")

    findings = scan_result["findings"]
    rule_counts = Counter(
        finding.get("rule_id", "UNKNOWN") for finding in findings
    )
    severity_counts = Counter(
        finding.get("severity", "UNKNOWN").upper()
        for finding in findings
    )

    lines.extend([
        "",
        separator,
        "  PROJECT-WIDE SUMMARY",
        separator,
        f"  Total findings : {len(findings)}",
        "",
        "  Findings by rule:",
    ])

    if rule_counts:
        for rule_id in sorted(rule_counts):
            lines.append(f"    {rule_id:<12}: {rule_counts[rule_id]}")
    else:
        lines.append("    None")

    lines.extend(["", "  Findings by severity:"])

    found_severity = False
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"):
        if severity_counts.get(severity):
            found_severity = True
            lines.append(f"    {severity:<12}: {severity_counts[severity]}")

    if not found_severity:
        lines.append("    None")

    lines.extend([
        "",
        separator,
        "  CRYPTOGUARD PROJECT SCAN COMPLETE",
        separator,
    ])

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Recursively scan a Python project with CryptoGuard."
    )
    parser.add_argument(
        "project_path",
        nargs="?",
        default=".",
        help="Project directory to scan (default: current directory).",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="DIR",
        help="Additional directory name to exclude. Can be repeated.",
    )

    args = parser.parse_args()

    try:
        result = scan_project(
            args.project_path,
            excluded_dirs=args.exclude,
        )
    except (FileNotFoundError, NotADirectoryError) as error:
        parser.error(str(error))

    print(format_project_report(result))

    # Non-zero exit when findings exist, useful in CI pipelines.
    return 1 if result["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
