"""JSON entry point for the VS Code extension's static workspace audit."""

import argparse
import json
import sys
from collections import Counter

try:
    from .audit_finding import normalize_finding
    from .dynamic_analysis import (
        DynamicAnalysisController,
        DynamicAnalysisRequest,
        EventProvenance,
        ExecutionStatus,
        IsolationCapabilities,
        detect_runtime_events,
    )
    from .project_scanner import format_project_report, scan_project
    from .remediation import recommend_finding
    from .source_edit import generate_source_edits
except ImportError:
    from audit_finding import normalize_finding
    from dynamic_analysis import (
        DynamicAnalysisController,
        DynamicAnalysisRequest,
        EventProvenance,
        ExecutionStatus,
        IsolationCapabilities,
        detect_runtime_events,
    )
    from project_scanner import format_project_report, scan_project
    from remediation import recommend_finding
    from source_edit import generate_source_edits


_EXECUTED_STATES = frozenset({
    ExecutionStatus.EXECUTION_STARTED,
    ExecutionStatus.EXECUTION_COMPLETED,
    ExecutionStatus.EXECUTION_TIMED_OUT,
    ExecutionStatus.EXECUTION_FAILED,
})


def _dynamic_payload():
    controller = DynamicAnalysisController()
    backend = controller.backend
    capabilities = getattr(backend, "capabilities", None)
    backend_registered = bool(
        isinstance(capabilities, IsolationCapabilities)
        and capabilities.satisfies_requirements
        and callable(getattr(backend, "execute", None))
    )
    result = controller.run(DynamicAnalysisRequest())
    coverage = result.coverage
    execution_occurred = (
        bool(coverage.targets_attempted)
        and coverage.execution_status in _EXECUTED_STATES
    )
    detection = detect_runtime_events(
        result.events,
        execution_verified=(
            coverage.isolation_available and execution_occurred
        ),
        correlation_registry=result.correlation_registry,
    )
    coverage.authentication_status = detection.authentication_status
    coverage.unassessed_observations = [
        dict(item) for item in detection.unassessed_observations
    ]
    coverage.record_events(result.events)

    runtime_observations = []
    synthetic_observations = []
    unverified_observations = []
    for event in result.events:
        serialized = event.to_dict()
        if event.provenance in {
            EventProvenance.SYNTHETIC,
            EventProvenance.TEST_FIXTURE,
        }:
            synthetic_observations.append(serialized)
        elif execution_occurred and coverage.isolation_available:
            runtime_observations.append(serialized)
        else:
            unverified_observations.append(serialized)

    findings = detection.findings
    runtime_findings = [
        finding.to_dict()
        for finding in findings
        if finding.evidence_source == "runtime"
    ]
    synthetic_findings = [
        finding.to_dict()
        for finding in findings
        if finding.evidence_source == "synthetic"
    ]
    unverified_findings = [
        finding.to_dict()
        for finding in findings
        if finding.evidence_source == "unverified"
    ]

    if not backend_registered:
        reason = getattr(
            backend,
            "reason",
            "No verified dynamic-analysis backend is registered.",
        )
    elif not execution_occurred:
        reason = "The static workspace audit did not request dynamic execution."
    else:
        reason = None

    unobserved_areas = []
    unassessed_areas = [
        "Runtime behavior and unexecuted paths remain unassessed.",
        "Unsupported cryptographic APIs remain unassessed.",
    ]
    if not execution_occurred:
        unobserved_areas.extend([
            "Workspace code was not executed.",
            "No runtime events were collected.",
        ])
    elif not runtime_observations:
        unobserved_areas.append(
            "No runtime events were observed; this does not establish safety."
        )

    return {
        "availability": "available" if backend_registered else "unavailable",
        "backend_registered": backend_registered,
        "execution_occurred": execution_occurred,
        "reason": reason,
        "coverage": coverage.to_dict(),
        "runtime_observations": runtime_observations,
        "synthetic_observations": synthetic_observations,
        "unverified_observations": unverified_observations,
        "runtime_findings": runtime_findings,
        "synthetic_findings": synthetic_findings,
        "unverified_findings": unverified_findings,
        "unobserved_areas": unobserved_areas,
        "unassessed_areas": unassessed_areas,
    }


def build_payload(project_root, progress_callback=None):
    """Run the existing static project scanner and return its display report."""
    result = scan_project(
        project_root,
        progress_callback=progress_callback,
    )
    static_findings = [
        normalize_finding(finding).to_dict()
        for finding in result["audit_findings"]
    ]
    source_edit_results = generate_source_edits(
        result["project_root"],
        static_findings,
    )
    for index, finding in enumerate(static_findings):
        advice = recommend_finding(finding)
        source_edit_result = source_edit_results.get(index)
        if source_edit_result:
            proposal = advice["proposal"]
            source_edit = source_edit_result["source_edit"]
            if (
                source_edit
                and advice["status"] == "supported"
                and advice["validation"]["status"] == "passed"
            ):
                proposal["source_edit"] = source_edit
                advice["validation"]["checks"].extend([
                    "the source edit matches the exact static finding and current file hash",
                    "the replacement changes only random.getrandbits to secrets.randbits with the original argument unchanged",
                    "the resulting Python source parses and passed structural, path, overlap, FIPS, and secret checks without execution",
                ])
                advice["validation"]["limitations"].append(
                    "Static AST validation does not establish application-level cryptographic correctness or runtime module behavior."
                )
            elif source_edit:
                source_edit_result["reason"] = (
                    "The remediation recommendation did not pass its existing validation."
                )
            reason = source_edit_result.get("reason")
            if reason:
                proposal["manual_decisions"].append(reason)
                advice["limitations"].append(
                    "No automatic source edit was generated: " + reason
                )
        finding["remediation_advice"] = advice
    severity_counts = Counter(
        (finding.get("severity") or "UNKNOWN").upper()
        for finding in static_findings
    )
    unassessed_findings = [
        finding for finding in static_findings
        if finding.get("finding_type") == "unassessed"
    ]
    return {
        "schema_version": 2,
        "project_root": result["project_root"],
        "files_discovered": result["files_discovered"],
        "files_scanned": result["files_scanned"],
        "files_skipped": len(result["files_skipped"]),
        "finding_count": len(static_findings),
        "report": format_project_report(result),
        "static_analysis": {
            "total_findings": len(static_findings),
            "findings_by_severity": dict(sorted(severity_counts.items())),
            "rule_ids": sorted({
                finding["rule_id"]
                for finding in static_findings
                if finding.get("rule_id")
            }),
            "findings": static_findings,
            "unassessed_count": len(unassessed_findings),
        },
        "dynamic_analysis": _dynamic_payload(),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Run CryptoGuard's static audit for the VS Code extension."
    )
    parser.add_argument("--workspace", required=True)
    args = parser.parse_args(argv)

    try:
        payload = build_payload(
            args.workspace,
            progress_callback=lambda completed, total: sys.stderr.write(
                f"CRYPTOGUARD_PROGRESS {completed} {total}\n"
            ),
        )
    except (FileNotFoundError, NotADirectoryError) as error:
        json.dump({
            "schema_version": 2,
            "error": "invalid_workspace",
            "message": str(error),
        }, sys.stdout)
        sys.stdout.write("\n")
        return 2

    json.dump(payload, sys.stdout, ensure_ascii=True)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
