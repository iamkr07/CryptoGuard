"""Coverage and explicit unassessed-state reporting for runtime analysis."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional

from .events import EventProvenance


class ExecutionStatus(str, Enum):
    NOT_REQUESTED = "not_requested"
    OPT_IN_MISSING = "opt_in_missing"
    ISOLATION_UNAVAILABLE = "isolation_unavailable"
    TARGET_REJECTED = "target_rejected"
    EXECUTION_BLOCKED = "execution_blocked"
    EXECUTION_STARTED = "execution_started"
    EXECUTION_COMPLETED = "execution_completed"
    EXECUTION_TIMED_OUT = "execution_timed_out"
    EXECUTION_FAILED = "execution_failed"


class ObservationStatus(str, Enum):
    NOT_ASSESSED = "not_assessed"
    RUNTIME_EVENTS_OBSERVED = "runtime_events_observed"
    SYNTHETIC_EVENTS_OBSERVED = "synthetic_events_observed"
    UNVERIFIED_EVENTS_OBSERVED = "unverified_events_observed"
    MIXED_PROVENANCE_EVENTS_OBSERVED = "mixed_provenance_events_observed"
    NO_RUNTIME_EVENTS_OBSERVED = "no_runtime_events_observed"


class AnalysisStatus(str, Enum):
    INCOMPLETE = "analysis_incomplete"
    COMPLETE = "analysis_complete"


@dataclass
class CoverageReport:
    requested: bool = False
    explicit_opt_in: bool = False
    isolation_available: bool = False
    selected_target: Optional[str] = None
    targets_attempted: list = field(default_factory=list)
    registered_hooks: list = field(default_factory=list)
    unsupported_apis: list = field(default_factory=list)
    instrumentation_failures: list = field(default_factory=list)
    observed_event_categories: list = field(default_factory=list)
    event_provenance_counts: dict = field(default_factory=dict)
    execution_status: ExecutionStatus = ExecutionStatus.NOT_REQUESTED
    status_history: list = field(
        default_factory=lambda: [ExecutionStatus.NOT_REQUESTED]
    )
    observation_status: ObservationStatus = ObservationStatus.NOT_ASSESSED
    analysis_status: AnalysisStatus = AnalysisStatus.INCOMPLETE
    authentication_status: str = "not_assessed"
    unassessed_observations: list = field(default_factory=list)
    detail_code: Optional[str] = None

    def transition(self, status):
        if not isinstance(status, ExecutionStatus):
            raise TypeError("status must be an ExecutionStatus")
        self.execution_status = status
        self.status_history.append(status)

    def record_events(self, events):
        events = tuple(events)
        provenance_counts = {}
        categories = set()
        for event in events:
            categories.add(event.category.value)
            provenance = event.provenance.value
            provenance_counts[provenance] = (
                provenance_counts.get(provenance, 0) + 1
            )
        self.observed_event_categories = sorted(categories)
        self.event_provenance_counts = dict(sorted(provenance_counts.items()))
        if not events:
            if self.execution_status is ExecutionStatus.EXECUTION_COMPLETED:
                self.observation_status = (
                    ObservationStatus.NO_RUNTIME_EVENTS_OBSERVED
                )
            return

        synthetic_provenance = {
            EventProvenance.TEST_FIXTURE,
            EventProvenance.SYNTHETIC,
        }
        observed_provenance = {event.provenance for event in events}
        if observed_provenance.issubset(synthetic_provenance):
            self.observation_status = (
                ObservationStatus.SYNTHETIC_EVENTS_OBSERVED
            )
        elif observed_provenance.intersection(synthetic_provenance):
            self.observation_status = (
                ObservationStatus.MIXED_PROVENANCE_EVENTS_OBSERVED
            )
        elif self.isolation_available:
            self.observation_status = (
                ObservationStatus.RUNTIME_EVENTS_OBSERVED
            )
        else:
            self.observation_status = (
                ObservationStatus.UNVERIFIED_EVENTS_OBSERVED
            )

    def to_dict(self):
        """Return a JSON-friendly snapshot suitable for a later audit report."""
        return {
            "requested": self.requested,
            "explicit_opt_in": self.explicit_opt_in,
            "isolation_available": self.isolation_available,
            "selected_target": self.selected_target,
            "targets_attempted": list(self.targets_attempted),
            "registered_hooks": list(self.registered_hooks),
            "unsupported_apis": list(self.unsupported_apis),
            "instrumentation_failures": list(self.instrumentation_failures),
            "observed_event_categories": list(
                self.observed_event_categories
            ),
            "event_provenance_counts": dict(self.event_provenance_counts),
            "execution_status": self.execution_status.value,
            "status_history": [
                status.value for status in self.status_history
            ],
            "observation_status": self.observation_status.value,
            "analysis_status": self.analysis_status.value,
            "authentication_status": self.authentication_status,
            "unassessed_observations": [
                dict(item) for item in self.unassessed_observations
            ],
            "detail_code": self.detail_code,
        }
