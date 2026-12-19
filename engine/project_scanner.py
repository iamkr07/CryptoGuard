"""
CryptoGuard project-wide Python scanner.

Recursively scans Python files through the unified audit engine while
preserving legacy finding dictionaries for existing consumers.
"""

import argparse
from collections import Counter
from pathlib import Path

try:
    from .audit_engine import audit_code
    from .audit_finding import normalize_finding
except ImportError:
    from audit_engine import audit_code
    from audit_finding import normalize_finding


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


def scan_project(project_root, excluded_dirs=None, progress_callback=None):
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
    completed = 0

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
            completed += 1
            if progress_callback is not None and (
                completed == len(files)
                or completed % max(1, len(files) // 100) == 0
            ):
                progress_callback(completed, len(files))
            continue

        audit_result = audit_code(source, file_path=relative_path)
        findings = audit_result["legacy_findings"]

        for finding in findings:
            finding["file"] = relative_path

        results.append({
            "file": relative_path,
            "findings": findings,
            "audit_findings": audit_result["findings"],
            "analyses": audit_result["analyses"],
            "status": audit_result["status"],
        })
        all_findings.extend(findings)
        completed += 1
        if progress_callback is not None and (
            completed == len(files)
            or completed % max(1, len(files) // 100) == 0
        ):
            progress_callback(completed, len(files))

    audit_findings = [
        finding
        for result in results
        for finding in result["audit_findings"]
    ]

    return {
        "project_root": str(root),
        "files_discovered": len(files),
        "files_scanned": len(results),
        "files_skipped": skipped_files,
        "results": results,
        "findings": all_findings,
        "audit_findings": audit_findings,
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

    findings_by_file = {}
    audit_findings = scan_result.get("audit_findings")
    if audit_findings is None:
        audit_findings = [
            {
                **normalize_finding(finding).to_dict(),
                "file_path": result["file"],
            }
            for result in results
            for finding in result["findings"]
        ]
    for finding in audit_findings:
        findings_by_file.setdefault(finding.get("file_path"), []).append(
            finding
        )

    for result in results:
        lines.extend([
            "",
            separator,
            f"  FILE: {result['file']}",
            separator,
        ])

        file_findings = findings_by_file.get(result["file"], [])

        if file_findings:
            for index, finding in enumerate(file_findings, 1):
                lines.extend([
                    "",
                    f"  Finding {index}",
                    f"  Rule ID       : {finding.get('rule_id') or 'N/A'}",
                    f"  Issue         : {finding.get('title', 'Unspecified finding')}",
                    f"  Severity      : {finding.get('severity') or 'UNKNOWN'}",
                    f"  Type          : {finding.get('finding_type', 'observation')}",
                ])
                if finding.get("line") is not None:
                    lines.append(f"  Line          : {finding['line']}")
                if finding.get("operation"):
                    lines.append(f"  Operation     : {finding['operation']}")
                if finding.get("parameter_set"):
                    lines.append(
                        f"  Parameter set : {finding['parameter_set']}"
                    )
                if finding.get("evidence"):
                    lines.append(f"  Evidence      : {finding['evidence']}")
                if finding.get("fips203_requirement_ids"):
                    lines.append(
                        "  FIPS 203 IDs  : "
                        + ", ".join(finding["fips203_requirement_ids"])
                    )
                if finding.get("fips203_references"):
                    lines.append(
                        "  FIPS 203 refs : "
                        + "; ".join(finding["fips203_references"])
                    )
                if finding.get("assessment_status"):
                    lines.append(
                        "  Assessment    : "
                        f"{finding['assessment_status']}"
                    )
        else:
            lines.append(
                "  No findings recorded for this file; this is not proof "
                "of security."
            )

    if scan_result["files_skipped"]:
        lines.extend(["", separator, "  FILES SKIPPED", separator])
        for item in scan_result["files_skipped"]:
            lines.append(f"  {item['file']}: {item['error']}")

    findings = audit_findings
    rule_counts = Counter(
        finding.get("rule_id") or "UNKNOWN" for finding in findings
    )
    severity_counts = Counter(
        (finding.get("severity") or "UNKNOWN").upper()
        for finding in findings
    )
    type_counts = Counter(
        finding.get("finding_type", "observation")
        for finding in findings
    )
    file_counts = Counter(
        finding.get("file_path") or "UNKNOWN" for finding in findings
    )
    requirement_counts = Counter(
        requirement_id
        for finding in findings
        for requirement_id in finding.get("fips203_requirement_ids", [])
    )

    lines.extend([
        "",
        separator,
        "  PROJECT-WIDE SUMMARY",
        separator,
        "  No findings are not proof of security.",
        f"  Total findings : {len(findings)}",
        f"  Security findings : {type_counts.get('issue', 0)}",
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

    lines.extend(["", "  Findings by type:"])
    for finding_type in (
        "issue",
        "informational",
        "observation",
        "unassessed",
    ):
        lines.append(
            f"    {finding_type:<16}: {type_counts.get(finding_type, 0)}"
        )

    lines.extend(["", "  Findings by file:"])
    if file_counts:
        for file_path in sorted(file_counts):
            lines.append(f"    {file_path:<32}: {file_counts[file_path]}")
    else:
        lines.append("    None")

    lines.extend(["", "  FIPS 203 traceability:"])
    if requirement_counts:
        for requirement_id in sorted(requirement_counts):
            lines.append(
                f"    {requirement_id:<20}: {requirement_counts[requirement_id]}"
            )
    else:
        lines.append("    No requirement references recorded")

    unassessed = [
        finding for finding in findings
        if finding.get("finding_type") == "unassessed"
    ]
    lines.extend(["", "  Explicitly unassessed records:"])
    if unassessed:
        for finding in unassessed:
            lines.append(
                f"    {finding.get('file_path') or 'UNKNOWN'}:"
                f"{finding.get('line') or '?'} "
                f"{finding.get('title', 'Unspecified finding')}"
            )
    else:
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
    return 1 if result["audit_findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
