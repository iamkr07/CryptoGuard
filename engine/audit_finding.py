"""Common finding representation and adapters for existing scanner outputs."""

import re
from collections.abc import Iterable, Mapping
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Optional, Tuple, Union


_SENSITIVE_FIELD_NAMES = (
    r"password|passwd|passphrase|secret|credential|token|"
    r"access[_\s-]?token|refresh[_\s-]?token|auth[_\s-]?token|"
    r"bearer[_\s-]?token|api[_\s-]?(?:key|token)|"
    r"private[_\s-]?key|secret[_\s-]?key|shared[_\s-]?secret|"
    r"encryption[_\s-]?key|signing[_\s-]?key|symmetric[_\s-]?key|"
    r"master[_\s-]?key|session[_\s-]?key|aes[_\s-]?key|"
    r"seed|coins|entropy|plaintext|ciphertext|iv|nonce|key"
)
_SENSITIVE_ASSIGNMENT_PREFIX = (
    r"(?P<prefix>(?P<field>[\"']?\b(?:"
    + _SENSITIVE_FIELD_NAMES
    + r")\b[\"']?)\s*(?::\s*[A-Za-z_][\w.\[\], |]*)?\s*[:=]\s*)"
)
_QUOTED_SECRET = (
    r"(?:[rubf]{0,2})?(?:"
    r'"""[\s\S]*?"""|'
    r"'''[\s\S]*?'''|"
    r'"(?:\\.|[^"\\])*"|'
    r"'(?:\\.|[^'\\])*'"
    r")"
)
_SENSITIVE_QUOTED_ASSIGNMENT = re.compile(
    _SENSITIVE_ASSIGNMENT_PREFIX + r"(?P<value>" + _QUOTED_SECRET + r")",
    re.IGNORECASE,
)
_SENSITIVE_UNQUOTED_ASSIGNMENT = re.compile(
    _SENSITIVE_ASSIGNMENT_PREFIX
    + r"(?P<value>(?:0[xX][\da-fA-F]+|[A-Za-z0-9][A-Za-z0-9._/+:-]{5,}))",
    re.IGNORECASE,
)
_SENSITIVE_MULTILINE_BLOCK = re.compile(
    _SENSITIVE_ASSIGNMENT_PREFIX
    + r"(?P<marker>[|>][-+]?\s*\r?\n)"
    + r"(?P<value>(?:[ \t]+[^\r\n]*(?:\r?\n|$))+)",
    re.IGNORECASE,
)
_PRIVATE_KEY_BLOCK = re.compile(
    r"(?P<begin>-----BEGIN [^-]*PRIVATE KEY-----)"
    r"[\s\S]*?"
    r"(?P<end>-----END [^-]*PRIVATE KEY-----)",
    re.IGNORECASE,
)
_ENCODED_KEY_ASSIGNMENT = re.compile(
    _SENSITIVE_ASSIGNMENT_PREFIX
    + r"(?P<value>(?:bytes|bytearray)\.fromhex|"
    + r"base64\.(?:b64decode|urlsafe_b64decode))"
    + r"\s*\([^)]*\)",
    re.IGNORECASE,
)

_UNASSESSED_STATUSES = frozenset({
    "not_assessed",
    "not_assessable",
    "not_statically_verifiable",
    "unassessed",
    "unresolved",
    "randomness_not_exposed_by_callsite",
})
_UNASSESSED_ASSESSMENTS = frozenset({
    "not_assessable",
    "not_statically_verifiable",
    "unassessed",
})


@dataclass(frozen=True)
class AuditFinding:
    """Normalized, serialization-friendly representation of one finding."""

    rule_id: Optional[str] = None
    title: str = "Unspecified finding"
    description: Optional[str] = None
    severity: Optional[str] = None
    category: Optional[str] = None
    file_path: Optional[str] = None
    line: Optional[int] = None
    column: Optional[int] = None
    evidence: Optional[str] = None
    explanation: Optional[str] = None
    remediation: Optional[str] = None
    fips203_requirement_ids: Tuple[str, ...] = ()
    fips203_references: Tuple[str, ...] = ()
    assessment_status: Optional[str] = None
    review_status: Optional[str] = None
    confidence: Optional[Union[str, int, float]] = None
    evidence_source: Optional[str] = "static"
    finding_type: str = "observation"
    api: Optional[str] = None
    mode: Optional[str] = None
    library_version: Optional[str] = None
    operation: Optional[str] = None
    parameter_set: Optional[str] = None
    run_id: Optional[str] = None
    observation_status: Optional[str] = None

    def to_dict(self):
        """Return a JSON-friendly copy without mutating this finding."""
        result = asdict(self)
        result["fips203_requirement_ids"] = list(
            self.fips203_requirement_ids
        )
        result["fips203_references"] = list(self.fips203_references)
        if self.run_id is None:
            result.pop("run_id")
        if self.observation_status is None:
            result.pop("observation_status")
        return result


def _text(record, *keys):
    for key in keys:
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            return _redact(value)
    return None


def redact_sensitive_text(value):
    """Redact common assignment-shaped secrets without mutating input.

    Covers quoted and triple-quoted assignments, likely high-entropy
    unquoted tokens, YAML-style indented blocks, PEM private-key blocks, and
    common hex/base64 decoding expressions. This is best-effort report
    protection, not universal secret detection; arbitrary encodings and
    secrets without recognizable labels or formats may remain.
    """
    value = _PRIVATE_KEY_BLOCK.sub(
        lambda match: (
            match.group("begin") + "<redacted>" + match.group("end")
        ),
        value,
    )
    value = _SENSITIVE_MULTILINE_BLOCK.sub(
        lambda match: match.group("prefix") + "<redacted>\n",
        value,
    )
    value = _SENSITIVE_QUOTED_ASSIGNMENT.sub(
        lambda match: match.group("prefix") + "<redacted>",
        value,
    )
    value = _ENCODED_KEY_ASSIGNMENT.sub(
        lambda match: match.group("prefix") + "<redacted>",
        value,
    )

    def redact_unquoted(match):
        secret = match.group("value")
        normalized = secret.lower()
        field_name = match.group("field").strip("\"'").lower()
        if normalized in {
            "none",
            "null",
            "true",
            "false",
            "unknown",
            "redacted",
        }:
            return match.group(0)
        if normalized.startswith((
            "ghp_",
            "github_pat_",
            "sk-",
            "pk_",
            "xox",
        )):
            return match.group("prefix") + "<redacted>"
        if field_name == "key":
            if re.fullmatch(r"(?:0x)?[a-fA-F0-9]{16,}", secret):
                return match.group("prefix") + "<redacted>"
            if (
                re.fullmatch(r"(?:[A-Za-z_]\w*\.)+[A-Za-z_]\w*", secret)
                or (
                    len(secret) < 24
                    and not any(
                        marker in normalized
                        for marker in (
                            "secret",
                            "token",
                            "password",
                            "credential",
                        )
                    )
                )
            ):
                return match.group(0)
        if re.fullmatch(r"[A-Za-z_]\w*", secret):
            if (
                len(secret) < 6
                or (
                    "_" in secret
                )
            ):
                return match.group(0)
            if not (
                any(char.isdigit() for char in secret)
                or any(
                    marker in normalized
                    for marker in (
                        "secret",
                        "token",
                        "password",
                        "credential",
                    )
                )
                or len(secret) >= 20
            ):
                return match.group(0)
        elif len(secret) < 8 and not secret.lower().startswith("0x"):
            return match.group(0)
        return match.group("prefix") + "<redacted>"

    return _SENSITIVE_UNQUOTED_ASSIGNMENT.sub(redact_unquoted, value)


_redact = redact_sensitive_text


def _strings(value, allow_scalar=True):
    if isinstance(value, str):
        return (value,) if allow_scalar and value.strip() else ()
    if isinstance(value, (list, tuple)):
        return tuple(
            item.strip()
            for item in value
            if isinstance(item, str) and item.strip()
        )
    return ()


def _positive_integer(record, *keys):
    for key in keys:
        value = record.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value > 0:
            return value
    return None


def _path(record):
    for key in ("file_path", "file", "path"):
        value = record.get(key)
        if isinstance(value, (str, Path)):
            return str(value)
    return None


def _finding_type(rule_id, severity, status, assessment_status):
    normalized_severity = (severity or "").upper()
    normalized_status = (status or "").lower()
    normalized_assessment = (assessment_status or "").lower()

    if rule_id and rule_id.startswith("CG"):
        return "issue"
    if (
        normalized_status in _UNASSESSED_STATUSES
        or normalized_assessment in _UNASSESSED_ASSESSMENTS
    ):
        return "unassessed"
    if rule_id == "MLKEM001" or normalized_severity == "INFO":
        return "informational"
    return "observation"


def normalize_finding(record):
    """Convert one legacy or ML-KEM analyzer dictionary to AuditFinding.

    Missing optional values remain ``None`` or empty tuples. Invalid records
    are rejected explicitly so callers cannot mistake skipped data for success.
    """
    if not isinstance(record, Mapping):
        raise TypeError("finding must be a mapping")

    rule_id = _text(record, "rule_id")
    title = _text(record, "title", "issue") or "Unspecified finding"
    severity = _text(record, "severity")
    status = _text(record, "review_status", "status")
    assessment_status = _text(
        record,
        "fips203_assessment",
        "assessment_status",
    )

    requirement_ids = _strings(
        record.get("fips203_requirement_ids", record.get("requirement_ids")),
        allow_scalar=False,
    )
    requirement_checks = record.get("requirement_checks")
    if isinstance(requirement_checks, (list, tuple)):
        requirement_ids += tuple(
            check["requirement_id"]
            for check in requirement_checks
            if isinstance(check, Mapping)
            and isinstance(check.get("requirement_id"), str)
        )
    requirement_ids = tuple(dict.fromkeys(requirement_ids))

    references = _strings(record.get("fips203_references"))
    references += _strings(record.get("fips203_reference"))
    references += _strings(record.get("fips203_length_note"))
    references = tuple(dict.fromkeys(_redact(item) for item in references))

    confidence = record.get("confidence")
    if isinstance(confidence, bool) or not isinstance(
        confidence,
        (str, int, float),
    ):
        confidence = None

    return AuditFinding(
        rule_id=rule_id,
        title=title,
        description=_text(record, "description"),
        severity=severity,
        category=_text(record, "category"),
        file_path=_path(record),
        line=_positive_integer(
            record,
            "line",
            "source_line",
            "operation_line",
        ),
        column=_positive_integer(
            record,
            "column",
            "source_column",
            "operation_column",
        ),
        evidence=_text(record, "evidence"),
        explanation=_text(record, "explanation"),
        remediation=_text(record, "remediation", "recommendation"),
        fips203_requirement_ids=requirement_ids,
        fips203_references=references,
        assessment_status=assessment_status,
        review_status=status,
        confidence=confidence,
        evidence_source=(
            _text(record, "evidence_source", "source_kind") or "static"
        ),
        finding_type=_finding_type(
            rule_id,
            severity,
            status,
            assessment_status,
        ),
        api=_text(record, "api", "source_api", "api_identity"),
        mode=_text(record, "mode", "cipher_mode"),
        library_version=_text(
            record,
            "library_version",
            "package_version",
        ),
        operation=_text(
            record,
            "operation",
            "operation_name",
            "operation_context",
        ),
        parameter_set=_text(record, "parameter_set"),
        run_id=_text(record, "run_id"),
        observation_status=_text(record, "observation_status"),
    )


def normalize_findings(records):
    """Normalize each input record exactly once, preserving input order."""
    if isinstance(records, (str, bytes, Mapping)) or not isinstance(
        records,
        Iterable,
    ):
        raise TypeError("findings must be an iterable of mappings")
    return tuple(normalize_finding(record) for record in records)
