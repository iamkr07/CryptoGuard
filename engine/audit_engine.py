"""Unified orchestration for traditional and ML-KEM source analysis."""

from dataclasses import replace
from hashlib import sha256

try:
    from .audit_finding import AuditFinding, normalize_finding
    from .mlkem_hash_analysis import analyze_mlkem_hash_usage
    from .mlkem_operation_analysis import (
        analyze_kpke_operations,
        analyze_mlkem_decaps,
        analyze_mlkem_encaps,
        analyze_mlkem_keygen,
        analyze_mlkem_polynomial_operations,
    )
    from .mlkem_randomness_analysis import analyze_mlkem_randomness
    from .scanner import scan_code
except ImportError:
    from audit_finding import AuditFinding, normalize_finding
    from mlkem_hash_analysis import analyze_mlkem_hash_usage
    from mlkem_operation_analysis import (
        analyze_kpke_operations,
        analyze_mlkem_decaps,
        analyze_mlkem_encaps,
        analyze_mlkem_keygen,
        analyze_mlkem_polynomial_operations,
    )
    from mlkem_randomness_analysis import analyze_mlkem_randomness
    from scanner import scan_code


_SEVERITY_RANK = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def _record_finding(record, file_path=None, default_title=None):
    normalized_record = dict(record)
    if file_path is not None:
        normalized_record.setdefault("file_path", file_path)
    if default_title is not None:
        normalized_record.setdefault("title", default_title)
    return normalize_finding(normalized_record)


def _identity(finding):
    if not finding.evidence or finding.line is None:
        return None
    if "<redacted>" in finding.evidence:
        return None
    evidence = finding.evidence or ""
    return (
        finding.finding_type,
        finding.evidence_source or "",
        finding.rule_id or "",
        finding.title,
        finding.file_path or "",
        finding.line or 0,
        finding.column or 0,
        sha256(evidence.encode("utf-8")).hexdigest(),
        finding.category or "",
        finding.api or "",
        finding.operation or "",
        finding.parameter_set or "",
        finding.description or "",
        finding.explanation or "",
        finding.remediation or "",
        finding.assessment_status or "",
        finding.review_status or "",
        finding.confidence,
        finding.run_id or "",
        finding.observation_status or "",
    )


def _severity(finding):
    value = (finding.severity or "").upper()
    return _SEVERITY_RANK.get(value, -1)


def _merge_findings(existing, incoming):
    severity = (
        incoming.severity
        if _severity(incoming) > _severity(existing)
        else existing.severity
    )
    return replace(
        existing,
        severity=severity,
        fips203_requirement_ids=tuple(sorted(set(
            existing.fips203_requirement_ids
            + incoming.fips203_requirement_ids
        ))),
        fips203_references=tuple(sorted(set(
            existing.fips203_references + incoming.fips203_references
        ))),
        description=existing.description or incoming.description,
        explanation=existing.explanation or incoming.explanation,
        remediation=existing.remediation or incoming.remediation,
        assessment_status=(
            existing.assessment_status or incoming.assessment_status
        ),
        review_status=existing.review_status or incoming.review_status,
        confidence=(
            existing.confidence
            if existing.confidence is not None
            else incoming.confidence
        ),
        api=existing.api or incoming.api,
        operation=existing.operation or incoming.operation,
        parameter_set=existing.parameter_set or incoming.parameter_set,
    )


def aggregate_findings(records):
    """Deduplicate records only when rule, location, and evidence agree."""
    unique = {}
    unmergeable_index = 0
    for record in records:
        finding = (
            record
            if isinstance(record, AuditFinding)
            else normalize_finding(record)
        )
        identity = _identity(finding)
        if identity is None:
            unique[("unmergeable", unmergeable_index)] = finding
            unmergeable_index += 1
            continue
        if identity in unique:
            unique[identity] = _merge_findings(unique[identity], finding)
        else:
            unique[identity] = finding

    return tuple(sorted(
        unique.values(),
        key=lambda finding: (
            finding.file_path or "",
            finding.line if finding.line is not None else 0,
            finding.column if finding.column is not None else 0,
            finding.rule_id or "",
            finding.finding_type,
            finding.evidence or "",
            finding.api or "",
            finding.operation or "",
        ),
    ))


def _analysis_finding(record, title, file_path):
    return _record_finding(record, file_path, title)


def audit_code(source_code, file_path=None):
    """Analyze source once through the coordinated scanner modules.

    ``findings`` contains normalized records. ``legacy_findings`` preserves
    the traditional scanner and ML-KEM recognition dictionaries for callers
    that still consume the original result shape.
    """
    traditional = scan_code(source_code)
    syntax_error = any(
        finding.get("rule_id") == "CG000"
        and finding.get("issue") == "Python syntax error"
        for finding in traditional
    )

    if syntax_error:
        return {
            "status": "syntax_error",
            "findings": [
                finding.to_dict()
                for finding in aggregate_findings(
                    _record_finding(item, file_path)
                    for item in traditional
                )
            ],
            "legacy_findings": [dict(item) for item in traditional],
            "analyses": {
                "mlkem_recognition": [],
                "operations": {
                    "kpke": [],
                    "polynomial": [],
                    "keygen": [],
                    "encaps": [],
                    "decaps": [],
                },
                "randomness": [],
                "hash_xof": [],
            },
        }

    recognition = [
        finding for finding in traditional
        if finding.get("rule_id") == "MLKEM001"
    ]
    if isinstance(source_code, str):
        source_markers = ("mlkem", "ml_kem", "kpke", "k_pke")
    elif isinstance(source_code, bytes):
        source_markers = (b"mlkem", b"ml_kem", b"kpke", b"k_pke")
    else:
        source_markers = ()
    lower_source = source_code.lower() if source_markers else b""
    has_mlkem_context = (
        not source_markers
        or any(marker in lower_source for marker in source_markers)
    )

    operation_analyses = {
        "kpke": (
            analyze_kpke_operations(source_code)
            if has_mlkem_context
            else []
        ),
        "polynomial": (
            analyze_mlkem_polynomial_operations(source_code)
            if has_mlkem_context
            else []
        ),
        "keygen": analyze_mlkem_keygen(source_code) if recognition else [],
        "encaps": analyze_mlkem_encaps(source_code) if recognition else [],
        "decaps": analyze_mlkem_decaps(source_code) if recognition else [],
    }
    randomness = (
        analyze_mlkem_randomness(source_code) if recognition else []
    )
    hash_xof = analyze_mlkem_hash_usage(source_code)

    candidates = [
        _record_finding(item, file_path)
        for item in traditional
    ]

    for records in operation_analyses.values():
        candidates.extend(
            _analysis_finding(
                item,
                f"ML-KEM operation analysis: {item.get('operation', item.get('category', 'operation'))}",
                file_path,
            )
            for item in records
        )

    for item in randomness:
        if (
            item.get("rule_id") == "CG008"
            and not item.get("report_as_new_finding", False)
        ):
            for index, finding in enumerate(candidates):
                matched_line = (
                    item.get("source_line")
                    or item.get("operation_line")
                )
                if (
                    finding.rule_id == "CG008"
                    and finding.line == matched_line
                    and finding.file_path == file_path
                ):
                    candidates[index] = replace(
                        finding,
                        fips203_requirement_ids=tuple(sorted(set(
                            finding.fips203_requirement_ids
                            + tuple(item.get("requirement_ids", ()))
                        ))),
                    )
            continue
        candidates.append(_analysis_finding(
            item,
            f"ML-KEM randomness analysis: {item.get('operation', 'operation')}",
            file_path,
        ))

    candidates.extend(
        _analysis_finding(
            item,
            f"ML-KEM hash/XOF observation: {item.get('algorithm', 'hash')}",
            file_path,
        )
        for item in hash_xof
    )

    legacy_findings = [dict(item) for item in traditional]

    return {
        "status": "analyzed",
        "findings": [
            finding.to_dict()
            for finding in aggregate_findings(candidates)
        ],
        "legacy_findings": legacy_findings,
        "analyses": {
            "mlkem_recognition": recognition,
            "operations": operation_analyses,
            "randomness": randomness,
            "hash_xof": hash_xof,
        },
    }


def audit_code_with_dynamic_analysis(
    source_code,
    request,
    file_path=None,
    controller=None,
):
    """Explicit opt-in integration; ordinary ``audit_code`` stays static-only."""
    try:
        from .dynamic_analysis.audit import build_dynamic_audit_result
        from .dynamic_analysis.execution import (
            DynamicAnalysisController,
        )
    except ImportError:
        from dynamic_analysis.audit import build_dynamic_audit_result
        from dynamic_analysis.execution import DynamicAnalysisController

    if controller is None:
        controller = DynamicAnalysisController()
    if not isinstance(controller, DynamicAnalysisController):
        raise TypeError("controller must be a DynamicAnalysisController")

    static_result = audit_code(source_code, file_path=file_path)
    dynamic_result = controller.run(request)
    return build_dynamic_audit_result(static_result, dynamic_result)
