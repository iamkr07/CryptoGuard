"""Opt-in registration and dispatch interface for future runtime API hooks."""

import re

from .events import (
    SUPPORTED_OPERATIONS,
    EventCategory,
    RuntimeEvent,
    RuntimeEventCollector,
)


_HOOK_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.-]{0,63}\Z")


class RuntimeInstrumentation:
    """Register hook identities and publish their already-sanitized events."""

    def __init__(self, collector):
        if not isinstance(collector, RuntimeEventCollector):
            raise TypeError("collector must be a RuntimeEventCollector")
        self._collector = collector
        self._hooks = {}
        self._registered_history = set()
        self._failures = set()
        self._unsupported_apis = set()

    @property
    def run_id(self):
        return self._collector.registry.run_id

    def new_correlation_id(self, purpose):
        """Create an opaque run token for a wrapper to retain and reuse."""
        return self._collector.registry.new_identifier(purpose)

    def correlation_id_for(self, value, purpose):
        """Create a keyed, run-local token without retaining the supplied value."""
        return self._collector.registry.correlation_id_for(value, purpose)

    def register_hook(self, hook_name, category, operation):
        if (
            not isinstance(hook_name, str)
            or not _HOOK_NAME.fullmatch(hook_name)
        ):
            raise ValueError("hook_name is malformed")
        if not isinstance(category, EventCategory):
            raise TypeError("category must be an EventCategory")
        if not isinstance(operation, str) or operation not in SUPPORTED_OPERATIONS:
            raise ValueError("operation is unsupported")
        if hook_name in self._hooks:
            raise ValueError("hook is already registered")
        self._hooks[hook_name] = (category, operation)
        self._registered_history.add(hook_name)

    def unregister_hook(self, hook_name):
        if hook_name not in self._hooks:
            raise ValueError("hook is not registered")
        del self._hooks[hook_name]

    @property
    def registered_hooks(self):
        return tuple(sorted(self._registered_history))

    @property
    def active_hooks(self):
        return tuple(sorted(self._hooks))

    @property
    def failures(self):
        return tuple(self._failures)

    @property
    def unsupported_apis(self):
        return tuple(sorted(self._unsupported_apis))

    def mark_unsupported_api(self, api_name):
        if not isinstance(api_name, str) or not _HOOK_NAME.fullmatch(api_name):
            raise ValueError("api_name is malformed")
        self._unsupported_apis.add(api_name)

    def record_failure(self, failure_code):
        if failure_code not in {
            "event_rejected",
            "metadata_unavailable",
            "restore_conflict",
        }:
            raise ValueError("instrumentation failure code is unsupported")
        self._failures.add(failure_code)

    def publish(self, hook_name, event):
        specification = self._hooks.get(hook_name)
        if specification is None:
            raise ValueError("hook is not registered")
        if type(event) is not RuntimeEvent:
            raise TypeError("event must be a validated RuntimeEvent")
        if (event.category, event.operation) != specification:
            raise ValueError("event does not match the registered hook")
        self._collector.collect(event)
