"""Explicit integration of dynamic observations with unified audit results."""

from collections import defaultdict
from collections.abc import Iterable

try:
    from ..audit_engine import aggregate_findings
    from ..audit_finding import AuditFinding, normalize_finding
except ImportError:
    from audit_engine import aggregate_findings
    from audit_finding import AuditFinding, normalize_finding

from .coverage import ExecutionStatus
from .detector import detect_runtime_events
from .execution import DynamicAnalysisResult


_COMPLETED_EXECUTION_STATES = frozenset({
    ExecutionStatus.EXECUTION_COMPLETED,
})


def correlate_static_runtime_findings(
    static_findings,
    runtime_findings,
    coverage,
):
    """Correlate only unique rule/location pairs; never merge evidence sources."""
    if not isinstance(static_findings, Iterable) or isinstance(
        static_findings,
        (str, bytes, dict),
    ):
        raise TypeError("static_findings must be an iterable")
    if not isinstance(runtime_findings, Iterable) or isinstance(
        runtime_findings,
        (str, bytes, dict),
    ):
        raise TypeError("runtime_findings must be an iterable")

    static = tuple(
        finding if isinstance(finding, AuditFinding)
        else normalize_finding(finding)
        for finding in static_findings
    )
    runtime = tuple(
        finding if isinstance(finding, AuditFinding)
        else normalize_finding(finding)
        for finding in runtime_findings
    )
    runtime = tuple(
        finding for finding in runtime
        if finding.evidence_source == "runtime"
    )

    def located(finding):
        if (
            finding.rule_id is None
            or finding.file_path is None
            or finding.line is None
        ):
            return None
        return finding.rule_id, finding.file_path, finding.line

    static_groups = defaultdict(list)
    runtime_groups = defaultdict(list)
    for index, finding in enumerate(static):
        key = located(finding)
        if key is not None:
            static_groups[key].append(index)
    for index, finding in enumerate(runtime):
        key = located(finding)
        if key is not None:
            runtime_groups[key].append(index)

    correlations = []
    ambiguous = []
    matched_static = set()
    for key in sorted(set(static_groups).intersection(runtime_groups)):
        static_indexes = static_groups[key]
        runtime_indexes = runtime_groups[key]
        if len(static_indexes) == 1 and len(runtime_indexes) == 1:
            static_index = static_indexes[0]
            runtime_index = runtime_indexes[0]
            correlations.append({
                "static_index": static_index,
                "runtime_index": runtime_index,
                "rule_id": key[0],
                "file_path": key[1],
                "line": key[2],
                "status": "same_rule_and_location",
                "severity_changed": False,
            })
            matched_static.add(static_index)
        else:
            ambiguous.append({
                "rule_id": key[0],
                "file_path": key[1],
                "line": key[2],
                "static_indexes": list(static_indexes),
                "runtime_indexes": list(runtime_indexes),
                "status": "ambiguous_location_match",
            })

    execution_completed = (
        coverage.isolation_available
        and bool(coverage.targets_attempted)
        and coverage.execution_status in _COMPLETED_EXECUTION_STATES
    )
    static_runtime_status = []
    for index, finding in enumerate(static):
        if index in matched_static:
            status = "runtime_observed"
            note = "A runtime finding matched this rule and source location."
        elif not execution_completed:
            status = "unassessed"
            note = (
                "No verified completed runtime execution covered this "
                "static finding."
            )
        else:
            status = "not_observed_in_supplied_runtime_findings"
            note = (
                "No corresponding runtime finding was supplied. This is not "
                "evidence that the static finding is false or that the code "
                "is safe."
            )
        static_runtime_status.append({
            "static_index": index,
            "rule_id": finding.rule_id,
            "file_path": finding.file_path,
            "line": finding.line,
            "status": status,
            "note": note,
        })

    return {
        "correlations": correlations,
        "ambiguous": ambiguous,
        "static_runtime_status": static_runtime_status,
        "runtime_only_indexes": [
            index for index in range(len(runtime))
            if not any(item["runtime_index"] == index for item in correlations)
        ],
        "note": (
            "Correlation is informational only; it does not suppress findings, "
            "change severity, or prove unobserved behavior absent."
        ),
    }


def build_dynamic_audit_result(static_result, dynamic_result):
    """Combine static findings with verified runtime findings, separately."""
    if not isinstance(dynamic_result, DynamicAnalysisResult):
        raise TypeError("dynamic_result must be a DynamicAnalysisResult")
    coverage = dynamic_result.coverage
    execution_verified = (
        coverage.isolation_available
        and bool(coverage.targets_attempted)
    )
    detection = detect_runtime_events(
        dynamic_result.events,
        execution_verified=execution_verified,
        correlation_registry=dynamic_result.correlation_registry,
    )
    coverage.authentication_status = detection.authentication_status
    coverage.unassessed_observations = [
        dict(item) for item in detection.unassessed_observations
    ]
    coverage.record_events(dynamic_result.events)

    runtime_findings = tuple(
        finding for finding in detection.findings
        if finding.evidence_source == "runtime"
    )
    synthetic_findings = tuple(
        finding for finding in detection.findings
        if finding.evidence_source == "synthetic"
    )
    unverified_findings = tuple(
        finding for finding in detection.findings
        if finding.evidence_source == "unverified"
    )
    static_findings = tuple(
        normalize_finding(finding)
        for finding in static_result["findings"]
    )
    correlation = correlate_static_runtime_findings(
        static_findings,
        runtime_findings,
        coverage,
    )
    combined_findings = aggregate_findings(
        static_findings + runtime_findings
    )

    return {
        "status": static_result["status"],
        "findings": [finding.to_dict() for finding in combined_findings],
        "static_findings": [
            finding.to_dict() for finding in static_findings
        ],
        "runtime_findings": [
            finding.to_dict() for finding in runtime_findings
        ],
        "synthetic_findings": [
            finding.to_dict() for finding in synthetic_findings
        ],
        "unverified_runtime_findings": [
            finding.to_dict() for finding in unverified_findings
        ],
        "legacy_findings": [dict(item) for item in static_result["legacy_findings"]],
        "analyses": static_result["analyses"],
        "dynamic_analysis": {
            "coverage": coverage.to_dict(),
            "detections": detection.to_dict(),
            "correlation": correlation,
            "limitations": [
                "Dynamic analysis observes only executed and instrumented paths.",
                "No observed event does not establish safety.",
                "Unsupported APIs and unexecuted behavior remain unassessed.",
                "Runtime observations do not establish FIPS validation, "
                "constant-time behavior, or algorithm correctness.",
            ],
        },
    }


def format_dynamic_audit_report(audit_result):
    """Render a concise report without compliance scores or safety claims."""
    dynamic = audit_result["dynamic_analysis"]
    coverage = dynamic["coverage"]
    lines = [
        "CRYPTOGUARD DYNAMIC AUDIT",
        "========================",
        "Execution status: " + coverage["execution_status"],
        "Observation status: " + coverage["observation_status"],
        "Analysis status: " + coverage["analysis_status"],
        "Authentication status: " + coverage["authentication_status"],
        "Actual runtime findings: "
        + str(len(audit_result["runtime_findings"])),
        "Synthetic/test findings: "
        + str(len(audit_result["synthetic_findings"])),
        "Unverified findings: "
        + str(len(audit_result["unverified_runtime_findings"])),
        "Static findings: " + str(len(audit_result["static_findings"])),
        "Registered hooks: "
        + (
            ", ".join(coverage["registered_hooks"])
            if coverage["registered_hooks"]
            else "none"
        ),
        "Unsupported APIs: "
        + (
            ", ".join(coverage["unsupported_apis"])
            if coverage["unsupported_apis"]
            else "none reported"
        ),
        "Instrumentation failures: "
        + (
            ", ".join(coverage["instrumentation_failures"])
            if coverage["instrumentation_failures"]
            else "none reported"
        ),
        "",
        "Dynamic analysis observes only executed and instrumented paths.",
        "No observed event does not establish safety.",
        "Unsupported APIs and unexecuted behavior remain unassessed.",
        "Runtime observations do not establish FIPS validation, "
        "constant-time behavior, or algorithm correctness.",
    ]
    for item in coverage["unassessed_observations"]:
        lines.append(
            "Unassessed {kind}: {status} ({event_id})".format(**item)
        )
    if coverage["detail_code"]:
        lines.insert(3, "Status detail: " + coverage["detail_code"])
    for finding in audit_result["runtime_findings"]:
        lines.extend([
            "",
            "[runtime] {rule_id} {severity}: {title}".format(**finding),
            "  {file}:{line}".format(
                file=finding.get("file_path") or "UNKNOWN",
                line=finding.get("line") or "?",
            ),
            "  " + (finding.get("evidence") or "No evidence string."),
        ])
    for finding in audit_result["synthetic_findings"]:
        lines.extend([
            "",
            "[synthetic/test only] {rule_id}: {title}".format(**finding),
        ])
    return "\n".join(lines)
