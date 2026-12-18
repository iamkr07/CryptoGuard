"""Opt-in runtime analysis primitives; static scanning does not import this package."""

from .coverage import (
    AnalysisStatus,
    CoverageReport,
    ExecutionStatus,
    ObservationStatus,
)
from .events import (
    EventCategory,
    EventCollectionStatus,
    EventProvenance,
    RunCorrelationRegistry,
    RuntimeEvent,
    RuntimeEventCollector,
)
from .execution import (
    BackendExecutionError,
    BackendResult,
    DynamicAnalysisController,
    DynamicAnalysisRequest,
    DynamicAnalysisResult,
    ExecutionLimits,
    IsolationCapabilities,
    IsolationBackend,
    TargetSelection,
    TargetValidationError,
    TemporaryWorkspace,
    detect_isolation_backend,
    validate_target,
)
from .instrumentation import RuntimeInstrumentation
from .hooks import (
    InstrumentationLifecycleError,
    InstrumentationSession,
    register_pycryptodome_hash_hooks,
    register_pycryptodome_hooks,
    register_python_crypto_hooks,
)
from .detector import RuntimeDetectionReport, detect_runtime_events

__all__ = [
    "AnalysisStatus",
    "BackendExecutionError",
    "BackendResult",
    "CoverageReport",
    "DynamicAnalysisController",
    "DynamicAnalysisRequest",
    "DynamicAnalysisResult",
    "EventCategory",
    "EventCollectionStatus",
    "EventProvenance",
    "ExecutionLimits",
    "ExecutionStatus",
    "IsolationCapabilities",
    "IsolationBackend",
    "InstrumentationLifecycleError",
    "InstrumentationSession",
    "ObservationStatus",
    "RunCorrelationRegistry",
    "RuntimeEvent",
    "RuntimeEventCollector",
    "RuntimeDetectionReport",
    "RuntimeInstrumentation",
    "TargetSelection",
    "TargetValidationError",
    "TemporaryWorkspace",
    "detect_isolation_backend",
    "detect_runtime_events",
    "register_pycryptodome_hooks",
    "register_pycryptodome_hash_hooks",
    "register_python_crypto_hooks",
    "validate_target",
]
