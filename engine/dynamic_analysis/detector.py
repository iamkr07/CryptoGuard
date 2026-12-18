"""Rule-based detection over validated, sanitized runtime observations."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Optional

try:
    from ..audit_finding import AuditFinding
except ImportError:
    from audit_finding import AuditFinding

from .events import (
    EventCategory,
    EventProvenance,
    RunCorrelationRegistry,
    RuntimeEvent,
)


_WEAK_ALGORITHMS = {
    "MD5": (
        "CG003",
        "Potential weak MD5 hash usage",
        "Use SHA-256 or a stronger approved hash for security-sensitive hashing.",
    ),
    "SHA-1": (
        "CG004",
        "Potential weak SHA-1 hash usage",
        "Use SHA-256 or a stronger approved hash instead of SHA-1.",
    ),
    "DES": (
        "CG005",
        "Weak DES cipher observed",
        "Replace DES with a modern authenticated cipher such as AES-GCM.",
    ),
    "3DES": (
        "CG006",
        "Weak 3DES cipher observed",
        "Replace 3DES with a modern authenticated cipher such as AES-GCM.",
    ),
    "RC4": (
        "CG007",
        "Weak RC4 cipher observed",
        "Replace RC4 with a modern authenticated cipher such as AES-GCM.",
    ),
}
_INSECURE_RANDOM_SOURCES = frozenset({
    "random",
    "random.random",
    "random.getrandbits",
})
_SECURE_RANDOM_SOURCES = frozenset({
    "os.urandom",
    "secrets.token_bytes",
    "secrets.token_hex",
    "secrets.randbelow",
    "cryptography.random",
})
_NONCE_MODES = frozenset({"CBC", "CFB", "OFB", "CTR", "GCM", "CCM", "XTS"})


@dataclass(frozen=True)
class RuntimeDetectionReport:
    run_id: Optional[str]
    findings: tuple
    unassessed_observations: tuple
    secure_randomness_observations: tuple
    authentication_status: str
    events_examined: int
    provenance_counts: dict

    def to_dict(self):
        return {
            "run_id": self.run_id,
            "findings": [finding.to_dict() for finding in self.findings],
            "unassessed_observations": [
                dict(item) for item in self.unassessed_observations
            ],
            "secure_randomness_observations": [
                dict(item) for item in self.secure_randomness_observations
            ],
            "authentication_status": self.authentication_status,
            "events_examined": self.events_examined,
            "provenance_counts": dict(self.provenance_counts),
            "limitations": [
                "Only supplied observations are analyzed.",
                "No observed event does not establish safety.",
                "Runtime observations do not establish FIPS validation, "
                "constant-time behavior, or algorithm correctness.",
            ],
        }


def _finding(event, source, rule_id, title, remediation, explanation):
    evidence_parts = [
        "Observed",
        event.algorithm,
        event.operation,
    ]
    if event.mode:
        evidence_parts.extend(("mode", event.mode))
    if event.key_length_bits is not None:
        evidence_parts.extend(("key_length_bits", str(event.key_length_bits)))
    if event.iv_nonce_length_bytes is not None:
        evidence_parts.extend((
            "iv_nonce_length_bytes",
            str(event.iv_nonce_length_bytes),
        ))
    evidence_parts.extend(("event_id", event.event_id))
    confidence = (
        "high"
        if source == "runtime"
        else "synthetic"
        if source == "synthetic"
        else "unverified"
    )
    return AuditFinding(
        rule_id=rule_id,
        title=title,
        description=title,
        severity="HIGH",
        category=event.category.value,
        file_path=event.source_file,
        line=event.source_line,
        evidence=" ".join(evidence_parts),
        explanation=explanation,
        remediation=remediation,
        assessment_status="observed",
        review_status=event.provenance.value,
        confidence=confidence,
        evidence_source=source,
        operation=event.operation,
        run_id=event.run_id,
        observation_status="observed",
    )


def _event_source(event, execution_verified):
    if event.provenance in {
        EventProvenance.TEST_FIXTURE,
        EventProvenance.SYNTHETIC,
    }:
        return "synthetic"
    return "runtime" if execution_verified else "unverified"


def _unassessed(event, kind, status, explanation):
    return {
        "kind": kind,
        "status": status,
        "run_id": event.run_id,
        "event_id": event.event_id,
        "source_file": event.source_file,
        "source_line": event.source_line,
        "evidence_source": event.provenance.value,
        "explanation": explanation,
    }


def _trusted_correlation_id(event, registry, purpose):
    identifier = (
        event.key_correlation_id if purpose == "key"
        else event.nonce_correlation_id
    )
    if (
        identifier is None
        or registry is None
        or registry.run_id != event.run_id
        or not registry.contains(identifier, purpose)
    ):
        return None
    return identifier


def detect_runtime_events(
    events,
    *,
    execution_verified=False,
    correlation_registry=None,
):
    """Detect supported patterns without inferring safety from absent events."""
    if isinstance(events, (str, bytes)) or not isinstance(events, Iterable):
        raise TypeError("events must be an iterable of RuntimeEvent values")
    if correlation_registry is not None and not isinstance(
        correlation_registry,
        RunCorrelationRegistry,
    ):
        raise TypeError("correlation_registry must be a RunCorrelationRegistry")

    records = tuple(events)
    if any(type(event) is not RuntimeEvent for event in records):
        raise TypeError("events must contain only validated RuntimeEvent values")
    run_ids = {event.run_id for event in records}
    if len(run_ids) > 1:
        raise ValueError("events from different runs cannot be analyzed together")
    run_id = next(iter(run_ids), None)
    if (
        run_id is not None
        and correlation_registry is not None
        and correlation_registry.run_id != run_id
    ):
        raise ValueError("correlation registry belongs to a different run")

    findings = []
    unassessed = []
    secure_randomness = []
    provenance_counts = Counter(
        event.provenance.value for event in records
    )
    authentication_configuration_observed = False
    authentication_verification_observed = False
    authentication_operation_observed = False
    authentication_unresolved = False
    cryptographic_operations = []
    nonce_candidates = []

    for event in records:
        source = _event_source(event, execution_verified)
        if event.category is EventCategory.CRYPTO_OPERATION:
            if event.algorithm in _WEAK_ALGORITHMS:
                rule_id, title, remediation = _WEAK_ALGORITHMS[event.algorithm]
                findings.append(_finding(
                    event,
                    source,
                    rule_id,
                    title,
                    remediation,
                    "The algorithm identifier was present in a validated "
                    "runtime event; this observation does not assess "
                    "algorithm correctness or implementation security.",
                ))
            if event.algorithm == "AES" and event.mode == "ECB":
                findings.append(_finding(
                    event,
                    source,
                    "CG002",
                    "Insecure AES-ECB mode observed",
                    "Avoid ECB mode; use an authenticated encryption mode "
                    "such as AES-GCM.",
                    "AES-ECB was directly identified by the event metadata.",
                ))
            if event.operation in {"encrypt", "decrypt", "initialize"}:
                cryptographic_operations.append(event)
            if (
                event.operation == "encrypt"
                and event.algorithm == "AES"
                and event.mode in _NONCE_MODES
                and event.iv_nonce_length_bytes is not None
            ):
                nonce_candidates.append(event)
            if event.authentication is True or (
                event.auth_tag_length_bytes is not None
            ):
                authentication_configuration_observed = True
            elif event.authentication is False:
                authentication_unresolved = True
                unassessed.append(_unassessed(
                    event,
                    "authentication_configuration",
                    "unresolved",
                    "The event reports authentication disabled; the "
                    "surrounding application protocol was not observed.",
                ))
        elif event.category is EventCategory.AUTHENTICATION:
            if event.operation == "verify":
                authentication_verification_observed = True
            else:
                authentication_operation_observed = True
        elif event.category is EventCategory.RANDOMNESS:
            source_api = event.randomness_source
            if event.security_sensitive is None:
                unassessed.append(_unassessed(
                    event,
                    "randomness_use",
                    "unresolved",
                    "The event does not establish whether this output was "
                    "used for security-sensitive material.",
                ))
            elif event.security_sensitive and (
                source_api in _INSECURE_RANDOM_SOURCES
            ):
                findings.append(_finding(
                    event,
                    source,
                    "CG008",
                    "Non-cryptographic randomness used for security-sensitive material",
                    "Use secrets or os.urandom for security-sensitive "
                    "random values.",
                    "The event explicitly marked the call as security "
                    "sensitive and identified a general-purpose PRNG.",
                ))
            elif event.security_sensitive and (
                source_api in _SECURE_RANDOM_SOURCES
            ):
                secure_randomness.append({
                    "run_id": event.run_id,
                    "event_id": event.event_id,
                    "source": source_api,
                    "status": "secure_api_observed",
                    "evidence_source": source,
                })
            elif event.security_sensitive:
                unassessed.append(_unassessed(
                    event,
                    "randomness_source",
                    "unsupported",
                    "The security-sensitive randomness source is unknown "
                    "or not supported by this detector.",
                ))

    # Confirm reuse only when the collector-issued tokens establish both
    # key and nonce identity within the same algorithm/mode/run.
    reuse_groups = defaultdict(list)
    unresolved_groups = defaultdict(list)
    for event in nonce_candidates:
        key_id = _trusted_correlation_id(event, correlation_registry, "key")
        nonce_id = _trusted_correlation_id(
            event,
            correlation_registry,
            "nonce",
        )
        if key_id is not None and nonce_id is not None:
            reuse_groups[(event.algorithm, event.mode, key_id, nonce_id)].append(
                event
            )
        else:
            unresolved_groups[(event.algorithm, event.mode)].append(event)

    for repeated in reuse_groups.values():
        if len(repeated) < 2:
            continue
        event = repeated[0]
        findings.append(_finding(
            event,
            _event_source(event, execution_verified),
            "CG002",
            "AES IV/nonce reuse observed for the same key and mode",
            "Use a fresh, unique IV/nonce for each encryption under a key.",
            "Repeated collector-issued key and IV/nonce identifiers matched "
            "within one run and identical algorithm/mode context.",
        ))

    for unresolved in unresolved_groups.values():
        for event in unresolved:
            unassessed.append(_unassessed(
                event,
                "iv_nonce_reuse",
                "unresolved",
                "Reuse was not confirmed because a collector-issued key or "
                "IV/nonce identity was unavailable.",
            ))

    if authentication_verification_observed:
        authentication_status = "verification_observed"
    elif authentication_configuration_observed:
        authentication_status = "authenticated_configuration_observed"
    elif authentication_operation_observed:
        authentication_status = "authentication_operation_observed"
    elif authentication_unresolved:
        authentication_status = "unresolved"
    elif any(
        event.operation in {"encrypt", "decrypt"}
        for event in cryptographic_operations
    ):
        authentication_status = "not_observed"
        for event in cryptographic_operations:
            if event.operation in {"encrypt", "decrypt"}:
                unassessed.append(_unassessed(
                    event,
                    "authentication_behavior",
                    "not_observed",
                    "No authentication/verification event was supplied; "
                    "its absence does not establish missing authentication.",
                ))
    else:
        authentication_status = "not_assessed"

    # Keep order deterministic and preserve separate event evidence.
    findings.sort(key=lambda finding: (
        finding.file_path or "",
        finding.line if finding.line is not None else 0,
        finding.rule_id or "",
        finding.run_id or "",
        finding.evidence or "",
        finding.evidence_source or "",
    ))
    unassessed.sort(key=lambda item: (
        item["kind"],
        item["source_file"] or "",
        item["source_line"] or 0,
        item["event_id"],
        item["status"],
    ))
    secure_randomness.sort(key=lambda item: item["event_id"])
    return RuntimeDetectionReport(
        run_id=run_id,
        findings=tuple(findings),
        unassessed_observations=tuple(unassessed),
        secure_randomness_observations=tuple(secure_randomness),
        authentication_status=authentication_status,
        events_examined=len(records),
        provenance_counts=dict(sorted(provenance_counts.items())),
    )
