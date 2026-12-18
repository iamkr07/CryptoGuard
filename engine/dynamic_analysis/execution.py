"""Fail-closed, opt-in execution controller and isolation backend contract.

No subprocess fallback is provided. A backend is trusted only after its
filesystem, network, process, resource, timeout, environment, output, and
cleanup enforcement has been independently verified.
"""

import platform
import stat
import tempfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional, Protocol, runtime_checkable

from .coverage import (
    AnalysisStatus,
    CoverageReport,
    ExecutionStatus,
)
from .events import (
    RunCorrelationRegistry,
    RuntimeEventCollector,
)
from .instrumentation import RuntimeInstrumentation


_BACKEND_DETAIL_CODES = frozenset({
    "backend_error",
    "backend_failed",
    "cleanup_failed",
    "execution_timed_out",
    "isolation_setup_failed",
    "launch_failed",
    "output_limit_exceeded",
    "resource_limit_exceeded",
    "target_rejected",
})


@dataclass(frozen=True)
class ExecutionLimits:
    timeout_seconds: int = 30
    memory_limit_mb: int = 512
    cpu_time_seconds: int = 30
    output_limit_bytes: int = 65_536
    process_limit: int = 8

    def __post_init__(self):
        limits = (
            ("timeout_seconds", self.timeout_seconds, 1, 300),
            ("memory_limit_mb", self.memory_limit_mb, 64, 2048),
            ("cpu_time_seconds", self.cpu_time_seconds, 1, 300),
            ("output_limit_bytes", self.output_limit_bytes, 1024, 1_048_576),
            ("process_limit", self.process_limit, 1, 32),
        )
        for name, value, minimum, maximum in limits:
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not minimum <= value <= maximum
            ):
                raise ValueError(name + " is outside the supported range")


@dataclass(frozen=True)
class DynamicAnalysisRequest:
    """A selected target only; there is deliberately no command or env field."""

    project_root: Optional[Path] = None
    target: Optional[Path] = None
    requested: bool = False
    explicit_opt_in: bool = False
    limits: ExecutionLimits = field(default_factory=ExecutionLimits)

    def __post_init__(self):
        if not isinstance(self.requested, bool):
            raise TypeError("requested must be a boolean")
        if not isinstance(self.explicit_opt_in, bool):
            raise TypeError("explicit_opt_in must be a boolean")
        if not isinstance(self.limits, ExecutionLimits):
            raise TypeError("limits must be ExecutionLimits")


@dataclass(frozen=True)
class TargetSelection:
    project_root: Path
    target: Path
    relative_target: str


class TargetValidationError(ValueError):
    """Path validation failure with a non-sensitive machine-readable code."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


def validate_target(project_root, target):
    """Resolve one existing Python file strictly beneath the chosen project."""
    if not isinstance(project_root, (str, Path)) or not isinstance(
        target,
        (str, Path),
    ):
        raise TargetValidationError("target_path_required")
    root_input = Path(project_root).expanduser()
    target_input = Path(target).expanduser()
    if root_input.is_symlink():
        raise TargetValidationError("symlink_target_rejected")
    if not target_input.is_absolute():
        target_input = root_input / target_input
    if target_input.is_symlink():
        raise TargetValidationError("symlink_target_rejected")
    try:
        root = root_input.resolve(strict=True)
        resolved_target = target_input.resolve(strict=True)
    except (OSError, RuntimeError):
        raise TargetValidationError("target_path_unavailable") from None
    if not root.is_dir():
        raise TargetValidationError("project_root_not_directory")
    try:
        relative = resolved_target.relative_to(root)
    except ValueError:
        raise TargetValidationError("target_outside_project") from None
    try:
        mode = resolved_target.stat().st_mode
    except OSError:
        raise TargetValidationError("target_path_unavailable") from None
    if not stat.S_ISREG(mode) or resolved_target.suffix.lower() != ".py":
        raise TargetValidationError("target_not_python_file")
    if any(part in {"", ".", ".."} for part in relative.parts):
        raise TargetValidationError("target_path_invalid")
    return TargetSelection(
        project_root=root,
        target=resolved_target,
        relative_target=relative.as_posix(),
    )


@dataclass(frozen=True)
class IsolationCapabilities:
    filesystem_restriction: bool = False
    network_disabled: bool = False
    process_restriction: bool = False
    resource_limits: bool = False
    timeout_enforced: bool = False
    controlled_environment: bool = False
    bounded_output: bool = False
    reliable_termination_and_cleanup: bool = False
    independently_verified: bool = False

    @property
    def satisfies_requirements(self):
        return all((
            self.filesystem_restriction,
            self.network_disabled,
            self.process_restriction,
            self.resource_limits,
            self.timeout_enforced,
            self.controlled_environment,
            self.bounded_output,
            self.reliable_termination_and_cleanup,
            self.independently_verified,
        ))


class BackendResultStatus(str, Enum):
    COMPLETED = "completed"
    TIMED_OUT = "timed_out"
    FAILED = "failed"


@dataclass(frozen=True)
class BackendResult:
    status: BackendResultStatus
    output_bytes: int = 0
    cleanup_completed: bool = True
    detail_code: Optional[str] = None

    def __post_init__(self):
        if not isinstance(self.status, BackendResultStatus):
            raise TypeError("status must be a BackendResultStatus")
        if (
            isinstance(self.output_bytes, bool)
            or not isinstance(self.output_bytes, int)
            or self.output_bytes < 0
        ):
            raise ValueError("output_bytes must be a non-negative integer")
        if not isinstance(self.cleanup_completed, bool):
            raise TypeError("cleanup_completed must be a boolean")
        if self.detail_code is not None and (
            not isinstance(self.detail_code, str)
            or self.detail_code not in _BACKEND_DETAIL_CODES
        ):
            raise ValueError("detail_code must be a safe status code")


class BackendExecutionError(Exception):
    """Expected backend failure; only a validated code can reach reports."""

    def __init__(self, detail_code="backend_error"):
        if (
            not isinstance(detail_code, str)
            or detail_code not in _BACKEND_DETAIL_CODES
        ):
            detail_code = "backend_error"
        self.detail_code = detail_code
        super().__init__("isolated backend execution failed")


def classify_backend_result(backend_result, limits):
    """Map a backend-reported outcome without implying that one ran."""
    if not isinstance(backend_result, BackendResult):
        raise TypeError("backend_result must be a BackendResult")
    if not isinstance(limits, ExecutionLimits):
        raise TypeError("limits must be ExecutionLimits")
    if not backend_result.cleanup_completed:
        return ExecutionStatus.EXECUTION_FAILED, "backend_cleanup_incomplete"
    if backend_result.output_bytes > limits.output_limit_bytes:
        return ExecutionStatus.EXECUTION_FAILED, "backend_output_limit_exceeded"
    if backend_result.status is BackendResultStatus.TIMED_OUT:
        return ExecutionStatus.EXECUTION_TIMED_OUT, "execution_timed_out"
    if backend_result.status is BackendResultStatus.FAILED:
        return (
            ExecutionStatus.EXECUTION_FAILED,
            backend_result.detail_code or "backend_failed",
        )
    return ExecutionStatus.EXECUTION_COMPLETED, backend_result.detail_code


@runtime_checkable
class IsolationBackend(Protocol):
    """Trusted adapter for a verified OS-enforced isolation mechanism."""

    @property
    def capabilities(self) -> IsolationCapabilities:
        """Describe independently verified enforcement properties."""

    def execute(
        self,
        target: TargetSelection,
        limits: ExecutionLimits,
        instrumentation: RuntimeInstrumentation,
    ) -> BackendResult:
        """Run exactly the selected target and clean up before returning.

        Implementations must not inherit the caller environment, execute a
        shell command, expose captured output, or return before terminating
        descendants and removing their temporary workspace.
        """


class UnavailableIsolationBackend:
    """Explicit marker for absent/unverified isolation; it cannot execute."""

    def __init__(self, reason):
        self.reason = reason
        self.capabilities = IsolationCapabilities()


def detect_isolation_backend(backends=()):
    """Select a registered backend only if every required capability is verified.

    Merely finding WSL, a subprocess API, or a temporary-directory facility
    does not establish a sandbox. No platform backend is registered here.
    """
    for backend in backends:
        capabilities = getattr(backend, "capabilities", None)
        if (
            isinstance(capabilities, IsolationCapabilities)
            and capabilities.satisfies_requirements
            and callable(getattr(backend, "execute", None))
        ):
            return backend
    system_name = platform.system()
    if system_name == "Windows":
        reason = (
            "No independently verified Windows isolation backend is "
            "registered; WSL or subprocess availability is not sufficient."
        )
    else:
        reason = (
            "No independently verified operating-system isolation backend "
            "is registered."
        )
    return UnavailableIsolationBackend(reason)


class TemporaryWorkspace:
    """Temporary-directory lifecycle helper; not an isolation boundary."""

    def __init__(self):
        self._directory = None

    def __enter__(self):
        self._directory = tempfile.TemporaryDirectory(
            prefix="cryptoguard-dynamic-"
        )
        return Path(self._directory.name)

    def __exit__(self, _exception_type, _exception, _traceback):
        del _exception_type, _exception, _traceback
        self._directory.cleanup()
        self._directory = None
        return False


@dataclass(frozen=True)
class DynamicAnalysisResult:
    coverage: CoverageReport
    events: tuple
    correlation_registry: Optional[RunCorrelationRegistry] = None

    def to_dict(self):
        return {
            "coverage": self.coverage.to_dict(),
            "runtime_events": [event.to_dict() for event in self.events],
        }


class DynamicAnalysisController:
    """Apply opt-in and target checks before calling a verified backend."""

    def __init__(self, backend=None, max_events=10_000):
        self.backend = (
            detect_isolation_backend()
            if backend is None
            else backend
        )
        self.max_events = max_events

    def run(self, request):
        if not isinstance(request, DynamicAnalysisRequest):
            raise TypeError("request must be a DynamicAnalysisRequest")
        coverage = CoverageReport(
            requested=request.requested,
            explicit_opt_in=request.explicit_opt_in,
        )
        if not request.requested:
            return DynamicAnalysisResult(coverage=coverage, events=())
        if not request.explicit_opt_in:
            coverage.transition(ExecutionStatus.OPT_IN_MISSING)
            coverage.detail_code = "explicit_opt_in_required"
            return DynamicAnalysisResult(coverage=coverage, events=())
        try:
            target = validate_target(request.project_root, request.target)
        except TargetValidationError as error:
            coverage.transition(ExecutionStatus.TARGET_REJECTED)
            coverage.detail_code = error.code
            return DynamicAnalysisResult(coverage=coverage, events=())

        coverage.selected_target = target.relative_target
        capabilities = getattr(self.backend, "capabilities", None)
        if not (
            isinstance(capabilities, IsolationCapabilities)
            and capabilities.satisfies_requirements
            and callable(getattr(self.backend, "execute", None))
        ):
            coverage.transition(ExecutionStatus.ISOLATION_UNAVAILABLE)
            coverage.detail_code = "verified_isolation_unavailable"
            return DynamicAnalysisResult(coverage=coverage, events=())

        coverage.isolation_available = True
        coverage.targets_attempted.append(target.relative_target)
        coverage.transition(ExecutionStatus.EXECUTION_STARTED)
        registry = RunCorrelationRegistry()
        collector = RuntimeEventCollector(
            registry,
            max_events=self.max_events,
        )
        instrumentation = RuntimeInstrumentation(collector)
        try:
            backend_result = self.backend.execute(
                target,
                request.limits,
                instrumentation,
            )
        except BackendExecutionError as error:
            coverage.transition(ExecutionStatus.EXECUTION_FAILED)
            coverage.detail_code = error.detail_code
            coverage.registered_hooks = list(instrumentation.registered_hooks)
            coverage.unsupported_apis = list(
                instrumentation.unsupported_apis
            )
            coverage.instrumentation_failures = list(
                instrumentation.failures
            )
            events = collector.snapshot()
            coverage.record_events(events)
            registry.close()
            return DynamicAnalysisResult(
                coverage=coverage,
                events=events,
                correlation_registry=registry,
            )
        if not isinstance(backend_result, BackendResult):
            raise TypeError("backend must return a BackendResult")

        outcome_status, detail_code = classify_backend_result(
            backend_result,
            request.limits,
        )
        coverage.transition(outcome_status)
        coverage.detail_code = detail_code

        events = collector.snapshot()
        coverage.registered_hooks = list(instrumentation.registered_hooks)
        coverage.unsupported_apis = list(instrumentation.unsupported_apis)
        coverage.instrumentation_failures = list(instrumentation.failures)
        coverage.record_events(events)
        coverage.analysis_status = AnalysisStatus.INCOMPLETE
        registry.close()
        return DynamicAnalysisResult(
            coverage=coverage,
            events=events,
            correlation_registry=registry,
        )
