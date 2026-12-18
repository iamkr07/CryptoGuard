"""Validated, secret-free runtime event records and run-scoped identifiers."""

import json
import base64
import hashlib
import hmac
import re
import secrets
import threading
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import PurePosixPath
from typing import Optional


class EventCategory(str, Enum):
    CRYPTO_OPERATION = "crypto_operation"
    RANDOMNESS = "randomness"
    KEY_MANAGEMENT = "key_management"
    AUTHENTICATION = "authentication"


class EventCollectionStatus(str, Enum):
    OBSERVED = "observed"
    PARTIAL = "partial"


class EventProvenance(str, Enum):
    INSTRUMENTATION_HOOK = "instrumentation_hook"
    RUNTIME_WRAPPER = "runtime_wrapper"
    TEST_FIXTURE = "test_fixture"
    SYNTHETIC = "synthetic"


_OPERATIONS = frozenset({
    "encrypt",
    "decrypt",
    "keygen",
    "encapsulate",
    "decapsulate",
    "sign",
    "verify",
    "hash",
    "derive",
    "random",
    "authenticate",
    "other",
    "initialize",
})
SUPPORTED_OPERATIONS = _OPERATIONS
_ALGORITHMS = frozenset({
    "AES",
    "AES-128",
    "AES-192",
    "AES-256",
    "MD5",
    "SHA-1",
    "ChaCha20",
    "ChaCha20-Poly1305",
    "RSA",
    "DES",
    "3DES",
    "RC4",
    "ECDSA",
    "Ed25519",
    "ML-KEM-512",
    "ML-KEM-768",
    "ML-KEM-1024",
    "SHA-256",
    "SHA-384",
    "SHA-512",
    "SHA3-256",
    "SHAKE128",
    "SHAKE256",
    "HMAC",
    "HKDF",
    "PBKDF2",
    "scrypt",
    "Argon2",
    "unknown",
})
_MODES = frozenset({
    "ECB",
    "CBC",
    "CFB",
    "OFB",
    "CTR",
    "GCM",
    "CCM",
    "XTS",
    "Poly1305",
    "unknown",
})
_RANDOMNESS_SOURCES = frozenset({
    "os.urandom",
    "secrets.token_bytes",
    "secrets.token_hex",
    "random",
    "random.random",
    "random.getrandbits",
    "secrets.randbelow",
    "os.urandom",
    "cryptography.random",
    "unknown",
})
_SOURCE_FILE_PATTERN = re.compile(
    r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*\Z"
)
_LONG_TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{32,}\Z")
_CORRELATION_PATTERN = re.compile(
    r"(?P<purpose>key|nonce)_[A-Za-z0-9_-]{20,}\Z"
)


def _optional_length(value, name, maximum):
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(name + " must be an integer or None")
    if value <= 0 or value > maximum:
        raise ValueError(name + " is outside the supported range")


def _validate_source_file(value):
    if value is None:
        return
    if (
        not isinstance(value, str)
        or len(value) > 255
        or "\\" in value
        or not _SOURCE_FILE_PATTERN.fullmatch(value)
    ):
        raise ValueError("source_file must be a safe project-relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts:
        raise ValueError("source_file must be a safe project-relative path")
    if any(
        _LONG_TOKEN_PATTERN.fullmatch(part)
        or re.search(
            r"(?:ghp_|github_pat_|sk-[A-Za-z0-9_-]{12,}|"
            r"(?:password|secret|token|credential)[=_-])",
            part,
            re.IGNORECASE,
        )
        for part in path.parts
    ):
        raise ValueError("source_file contains sensitive-looking metadata")


@dataclass(frozen=True)
class RuntimeEvent:
    """One validated observation; fields intentionally exclude raw values."""

    run_id: str
    category: EventCategory
    operation: str
    algorithm: str = "unknown"
    mode: Optional[str] = None
    key_length_bits: Optional[int] = None
    iv_nonce_length_bytes: Optional[int] = None
    random_output_length_bytes: Optional[int] = None
    authentication: Optional[bool] = None
    security_sensitive: Optional[bool] = None
    auth_tag_length_bytes: Optional[int] = None
    randomness_source: Optional[str] = None
    source_file: Optional[str] = None
    source_line: Optional[int] = None
    key_correlation_id: Optional[str] = None
    nonce_correlation_id: Optional[str] = None
    collection_status: EventCollectionStatus = EventCollectionStatus.OBSERVED
    provenance: EventProvenance = EventProvenance.INSTRUMENTATION_HOOK
    event_id: str = field(default_factory=lambda: str(uuid.uuid4()))

    def __post_init__(self):
        if not isinstance(self.run_id, str) or not re.fullmatch(
            r"run_[0-9a-f]{32}", self.run_id
        ):
            raise ValueError("run_id must be a run-scoped identifier")
        if not isinstance(self.category, EventCategory):
            raise TypeError("category must be an EventCategory")
        if not isinstance(self.collection_status, EventCollectionStatus):
            raise TypeError(
                "collection_status must be an EventCollectionStatus"
            )
        if not isinstance(self.provenance, EventProvenance):
            raise TypeError("provenance must be an EventProvenance")
        if not isinstance(self.operation, str) or self.operation not in _OPERATIONS:
            raise ValueError("operation is unsupported")
        if not isinstance(self.algorithm, str) or self.algorithm not in _ALGORITHMS:
            raise ValueError("algorithm is unsupported")
        if self.mode is not None and (
            not isinstance(self.mode, str) or self.mode not in _MODES
        ):
            raise ValueError("mode is unsupported")
        if self.randomness_source is not None and (
            not isinstance(self.randomness_source, str)
            or self.randomness_source not in _RANDOMNESS_SOURCES
        ):
            raise ValueError("randomness_source is unsupported")
        if self.authentication is not None and not isinstance(
            self.authentication, bool
        ):
            raise TypeError("authentication must be a boolean or None")
        if self.security_sensitive is not None and not isinstance(
            self.security_sensitive, bool
        ):
            raise TypeError("security_sensitive must be a boolean or None")

        _optional_length(self.key_length_bits, "key_length_bits", 1_048_576)
        _optional_length(
            self.iv_nonce_length_bytes,
            "iv_nonce_length_bytes",
            65_536,
        )
        _optional_length(
            self.random_output_length_bytes,
            "random_output_length_bytes",
            65_536,
        )
        _optional_length(
            self.auth_tag_length_bytes,
            "auth_tag_length_bytes",
            65_536,
        )
        _validate_source_file(self.source_file)
        if self.source_line is not None and (
            isinstance(self.source_line, bool)
            or not isinstance(self.source_line, int)
            or self.source_line <= 0
        ):
            raise ValueError("source_line must be a positive integer")
        for value, purpose in (
            (self.key_correlation_id, "key"),
            (self.nonce_correlation_id, "nonce"),
        ):
            if value is not None:
                match = (
                    _CORRELATION_PATTERN.fullmatch(value)
                    if isinstance(value, str)
                    else None
                )
                if match is None or match.group("purpose") != purpose:
                    raise ValueError("correlation identifier is malformed")
        try:
            uuid.UUID(self.event_id)
        except (ValueError, TypeError, AttributeError):
            raise ValueError("event_id must be a UUID") from None

    def to_dict(self):
        """Return only the schema's explicitly approved, non-secret fields."""
        return {
            "event_id": self.event_id,
            "run_id": self.run_id,
            "category": self.category.value,
            "operation": self.operation,
            "algorithm": self.algorithm,
            "mode": self.mode,
            "key_length_bits": self.key_length_bits,
            "iv_nonce_length_bytes": self.iv_nonce_length_bytes,
            "random_output_length_bytes": self.random_output_length_bytes,
            "authentication": self.authentication,
            "security_sensitive": self.security_sensitive,
            "auth_tag_length_bytes": self.auth_tag_length_bytes,
            "randomness_source": self.randomness_source,
            "source_file": self.source_file,
            "source_line": self.source_line,
            "key_correlation_id": self.key_correlation_id,
            "nonce_correlation_id": self.nonce_correlation_id,
            "collection_status": self.collection_status.value,
            "provenance": self.provenance.value,
        }

    def to_json(self):
        """Serialize the validated schema without arbitrary object metadata."""
        return json.dumps(self.to_dict(), sort_keys=True)


class RunCorrelationRegistry:
    """Issue opaque IDs; callers retain and reuse IDs without retaining secrets."""

    def __init__(self):
        self.run_id = "run_" + uuid.uuid4().hex
        self._identifiers = {"key": set(), "nonce": set()}
        self._run_key = bytearray(secrets.token_bytes(32))
        self._closed = False

    def new_identifier(self, purpose):
        if purpose not in self._identifiers:
            raise ValueError("correlation purpose is unsupported")
        if self._closed:
            raise RuntimeError("correlation registry is closed")
        self._check_capacity()
        identifier = purpose + "_" + secrets.token_urlsafe(24)
        self._identifiers[purpose].add(identifier)
        return identifier

    def correlation_id_for(self, value, purpose):
        """Return a run-keyed token for bytes-like material without retaining it."""
        if purpose not in self._identifiers:
            raise ValueError("correlation purpose is unsupported")
        if self._closed:
            raise RuntimeError("correlation registry is closed")
        if not isinstance(value, (bytes, bytearray, memoryview)):
            return None
        material = memoryview(value)
        if not material.contiguous:
            return None
        digest = hmac.new(
            self._run_key,
            purpose.encode("ascii") + b"\0" + material,
            hashlib.sha256,
        ).digest()
        identifier = purpose + "_" + base64.urlsafe_b64encode(
            digest[:18]
        ).decode("ascii").rstrip("=")
        if identifier not in self._identifiers[purpose]:
            self._check_capacity()
            self._identifiers[purpose].add(identifier)
        return identifier

    def _check_capacity(self):
        if sum(len(items) for items in self._identifiers.values()) >= 100_000:
            raise RuntimeError("correlation identifier capacity exceeded")

    def close(self):
        """Best-effort clearing of the ephemeral run key; never persisted."""
        for index in range(len(self._run_key)):
            self._run_key[index] = 0
        self._closed = True

    def contains(self, identifier, purpose):
        return (
            purpose in self._identifiers
            and identifier in self._identifiers[purpose]
        )


class RuntimeEventCollector:
    """Collect validated events in memory with a fixed per-run bound."""

    def __init__(self, registry, max_events=10_000):
        if not isinstance(registry, RunCorrelationRegistry):
            raise TypeError("registry must be a RunCorrelationRegistry")
        if (
            isinstance(max_events, bool)
            or not isinstance(max_events, int)
            or not 1 <= max_events <= 100_000
        ):
            raise ValueError("max_events is outside the supported range")
        self.registry = registry
        self.max_events = max_events
        self._events = []
        self._lock = threading.Lock()

    def collect(self, event):
        if type(event) is not RuntimeEvent:
            raise TypeError("event must be a validated RuntimeEvent")
        if event.run_id != self.registry.run_id:
            raise ValueError("event belongs to a different analysis run")
        if (
            event.key_correlation_id is not None
            and not self.registry.contains(event.key_correlation_id, "key")
        ):
            raise ValueError("key correlation identifier was not issued")
        if (
            event.nonce_correlation_id is not None
            and not self.registry.contains(
                event.nonce_correlation_id,
                "nonce",
            )
        ):
            raise ValueError("nonce correlation identifier was not issued")
        with self._lock:
            if len(self._events) >= self.max_events:
                raise RuntimeError("runtime event capacity exceeded")
            self._events.append(event)

    def snapshot(self):
        with self._lock:
            return tuple(self._events)
