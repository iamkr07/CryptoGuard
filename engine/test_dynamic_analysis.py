import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

try:
    from .audit_engine import audit_code
    from .dynamic_analysis import (
        AnalysisStatus,
        BackendResult,
        CoverageReport,
        DynamicAnalysisController,
        DynamicAnalysisRequest,
        EventCategory,
        EventProvenance,
        ExecutionLimits,
        ExecutionStatus,
        IsolationCapabilities,
        ObservationStatus,
        RunCorrelationRegistry,
        RuntimeEvent,
        RuntimeEventCollector,
        RuntimeInstrumentation,
        TargetValidationError,
        TemporaryWorkspace,
        detect_isolation_backend,
        validate_target,
    )
    from .dynamic_analysis.execution import BackendResultStatus
    from .dynamic_analysis import execution as dynamic_execution
    from .project_scanner import scan_project
except ImportError:
    from audit_engine import audit_code
    from dynamic_analysis import (
        AnalysisStatus,
        BackendResult,
        CoverageReport,
        DynamicAnalysisController,
        DynamicAnalysisRequest,
        EventCategory,
        EventProvenance,
        ExecutionLimits,
        ExecutionStatus,
        IsolationCapabilities,
        ObservationStatus,
        RunCorrelationRegistry,
        RuntimeEvent,
        RuntimeEventCollector,
        RuntimeInstrumentation,
        TargetValidationError,
        TemporaryWorkspace,
        detect_isolation_backend,
        validate_target,
    )
    from dynamic_analysis.execution import BackendResultStatus
    import dynamic_analysis.execution as dynamic_execution
    from project_scanner import scan_project


class MockUnverifiedBackend:
    """Unverified test double; the controller must never invoke it."""

    capabilities = IsolationCapabilities()

    def __init__(self):
        self.calls = []

    def execute(self, target, limits, instrumentation):
        self.calls.append((target, limits, instrumentation))
        raise AssertionError("unverified backend must not be invoked")


class DynamicEventTests(unittest.TestCase):
    def test_event_schema_validates_and_serializes_only_safe_fields(self):
        registry = RunCorrelationRegistry()
        key_id = registry.new_identifier("key")
        nonce_id = registry.new_identifier("nonce")
        event = RuntimeEvent(
            run_id=registry.run_id,
            category=EventCategory.CRYPTO_OPERATION,
            operation="encrypt",
            algorithm="AES",
            mode="GCM",
            key_length_bits=256,
            iv_nonce_length_bytes=12,
            authentication=True,
            auth_tag_length_bytes=16,
            source_file="src/crypto.py",
            source_line=12,
            key_correlation_id=key_id,
            nonce_correlation_id=nonce_id,
        )

        serialized = event.to_json()
        payload = json.loads(serialized)
        self.assertEqual(payload["key_length_bits"], 256)
        self.assertEqual(payload["iv_nonce_length_bytes"], 12)
        self.assertEqual(payload["auth_tag_length_bytes"], 16)
        self.assertEqual(payload["source_file"], "src/crypto.py")
        self.assertEqual(payload["key_correlation_id"], key_id)
        self.assertNotIn("key", payload.get("key", ""))
        self.assertNotIn("secret", serialized.lower())

    def test_rejects_malformed_and_unsupported_event_metadata(self):
        registry = RunCorrelationRegistry()
        base = {
            "run_id": registry.run_id,
            "category": EventCategory.CRYPTO_OPERATION,
            "operation": "encrypt",
        }
        invalid = (
            {"algorithm": "raw-secret-value"},
            {"mode": "unknown-secret"},
            {"key_length_bits": True},
            {"source_file": "../outside.py"},
            {"source_line": 0},
            {"key_correlation_id": "key_plaintext"},
        )
        for extra in invalid:
            with self.subTest(extra=extra):
                with self.assertRaises((TypeError, ValueError)):
                    RuntimeEvent(**base, **extra)

    def test_collector_rejects_unissued_and_foreign_run_identifiers(self):
        first_registry = RunCorrelationRegistry()
        collector = RuntimeEventCollector(first_registry)
        unissued = RuntimeEvent(
            run_id=first_registry.run_id,
            category=EventCategory.CRYPTO_OPERATION,
            operation="encrypt",
            key_correlation_id="key_" + "a" * 24,
        )
        with self.assertRaises(ValueError):
            collector.collect(unissued)

        foreign = RuntimeEvent(
            run_id=RunCorrelationRegistry().run_id,
            category=EventCategory.CRYPTO_OPERATION,
            operation="encrypt",
        )
        with self.assertRaises(ValueError):
            collector.collect(foreign)

    def test_correlation_identifiers_are_opaque_and_run_scoped(self):
        first = RunCorrelationRegistry()
        second = RunCorrelationRegistry()
        first_id = first.new_identifier("key")
        second_id = second.new_identifier("key")

        self.assertNotEqual(first.run_id, second.run_id)
        self.assertNotEqual(first_id, second_id)
        self.assertTrue(first.contains(first_id, "key"))
        self.assertFalse(second.contains(first_id, "key"))
        self.assertNotIn("secret", first_id.lower())

    def test_repeated_observations_can_reuse_a_run_key_identifier(self):
        registry = RunCorrelationRegistry()
        collector = RuntimeEventCollector(registry)
        key_id = registry.new_identifier("key")
        for _ in range(2):
            collector.collect(RuntimeEvent(
                run_id=registry.run_id,
                category=EventCategory.CRYPTO_OPERATION,
                operation="encrypt",
                algorithm="AES",
                key_correlation_id=key_id,
            ))
        self.assertEqual(
            [event.key_correlation_id for event in collector.snapshot()],
            [key_id, key_id],
        )

    def test_collector_enforces_event_capacity(self):
        registry = RunCorrelationRegistry()
        collector = RuntimeEventCollector(registry, max_events=1)
        event = RuntimeEvent(
            run_id=registry.run_id,
            category=EventCategory.RANDOMNESS,
            operation="random",
            randomness_source="os.urandom",
        )
        collector.collect(event)
        with self.assertRaises(RuntimeError):
            collector.collect(event)

    def test_instrumentation_requires_registered_matching_hook(self):
        registry = RunCorrelationRegistry()
        collector = RuntimeEventCollector(registry)
        instrumentation = RuntimeInstrumentation(collector)
        event = RuntimeEvent(
            run_id=registry.run_id,
            category=EventCategory.CRYPTO_OPERATION,
            operation="encrypt",
            algorithm="AES",
        )
        with self.assertRaises(ValueError):
            instrumentation.publish("missing", event)
        instrumentation.register_hook(
            "fixture.encrypt",
            EventCategory.CRYPTO_OPERATION,
            "encrypt",
        )
        instrumentation.publish("fixture.encrypt", event)
        self.assertEqual(collector.snapshot(), (event,))


class DynamicExecutionTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary_directory.name)
        self.target = self.root / "sample.py"
        self.target.write_text("value = 1\n", encoding="utf-8")

    def tearDown(self):
        self.temporary_directory.cleanup()

    def request(self, **overrides):
        values = {
            "project_root": self.root,
            "target": self.target,
            "requested": True,
            "explicit_opt_in": True,
        }
        values.update(overrides)
        return DynamicAnalysisRequest(**values)

    def test_execution_is_disabled_by_default(self):
        backend = MockUnverifiedBackend()
        result = DynamicAnalysisController(backend).run(
            DynamicAnalysisRequest()
        )

        self.assertEqual(
            result.coverage.execution_status,
            ExecutionStatus.NOT_REQUESTED,
        )
        self.assertFalse(backend.calls)

    def test_missing_opt_in_refuses_execution(self):
        backend = MockUnverifiedBackend()
        result = DynamicAnalysisController(backend).run(
            self.request(explicit_opt_in=False)
        )

        self.assertEqual(
            result.coverage.execution_status,
            ExecutionStatus.OPT_IN_MISSING,
        )
        self.assertEqual(result.coverage.detail_code, "explicit_opt_in_required")
        self.assertFalse(backend.calls)

    def test_default_backend_fails_closed_even_after_opt_in(self):
        controller = DynamicAnalysisController()
        result = controller.run(self.request())

        self.assertEqual(
            result.coverage.execution_status,
            ExecutionStatus.ISOLATION_UNAVAILABLE,
        )
        self.assertFalse(result.coverage.isolation_available)
        self.assertFalse(result.coverage.targets_attempted)
        self.assertEqual(result.coverage.analysis_status, AnalysisStatus.INCOMPLETE)
        self.assertFalse(callable(
            getattr(controller.backend, "execute", None)
        ))

    def test_target_validation_rejects_outside_and_non_python_targets(self):
        outside = self.root.parent / "outside.py"
        outside.write_text("value = 1\n", encoding="utf-8")
        try:
            with self.assertRaises(TargetValidationError):
                validate_target(self.root, outside)
            text_file = self.root / "notes.txt"
            text_file.write_text("not executable\n", encoding="utf-8")
            with self.assertRaises(TargetValidationError):
                validate_target(self.root, text_file)
        finally:
            outside.unlink()

    def test_relative_target_is_resolved_from_the_explicit_project_root(self):
        selection = validate_target(self.root, Path("sample.py"))
        self.assertEqual(selection.target, self.target.resolve())
        self.assertEqual(selection.relative_target, "sample.py")

    def test_rejected_target_never_reaches_backend(self):
        backend = MockUnverifiedBackend()
        result = DynamicAnalysisController(backend).run(
            self.request(target=self.root.parent / "outside.py")
        )

        self.assertEqual(
            result.coverage.execution_status,
            ExecutionStatus.TARGET_REJECTED,
        )
        self.assertFalse(backend.calls)

    def test_capability_detection_requires_all_verified_controls(self):
        backend = MockUnverifiedBackend()
        incomplete = IsolationCapabilities(
            filesystem_restriction=True,
            network_disabled=True,
            process_restriction=True,
            resource_limits=True,
            timeout_enforced=True,
            controlled_environment=True,
            bounded_output=True,
            reliable_termination_and_cleanup=True,
            independently_verified=False,
        )
        backend.capabilities = incomplete
        unavailable = detect_isolation_backend([backend])
        self.assertFalse(unavailable.capabilities.satisfies_requirements)

    def test_platform_detection_does_not_treat_wsl_or_subprocess_as_sandbox(self):
        with patch.object(
            dynamic_execution.platform,
            "system",
            return_value="Windows",
        ):
            backend = detect_isolation_backend()
        self.assertFalse(backend.capabilities.satisfies_requirements)
        self.assertIn("WSL", backend.reason)

    def test_unverified_backend_cannot_execute_even_with_explicit_opt_in(self):
        backend = MockUnverifiedBackend()
        limits = ExecutionLimits(
            timeout_seconds=12,
            memory_limit_mb=256,
            cpu_time_seconds=10,
            output_limit_bytes=4096,
            process_limit=2,
        )
        result = DynamicAnalysisController(backend).run(
            self.request(limits=limits)
        )

        self.assertEqual(
            result.coverage.execution_status,
            ExecutionStatus.ISOLATION_UNAVAILABLE,
        )
        self.assertFalse(backend.calls)
        self.assertFalse(result.coverage.isolation_available)
        self.assertFalse(result.coverage.targets_attempted)
        self.assertEqual(
            result.coverage.analysis_status,
            AnalysisStatus.INCOMPLETE,
        )

    def test_backend_outcome_classification_reports_limits_without_execution(self):
        try:
            from .dynamic_analysis.execution import classify_backend_result
        except ImportError:
            from dynamic_analysis.execution import classify_backend_result

        timeout_result = classify_backend_result(
            BackendResult(BackendResultStatus.TIMED_OUT),
            ExecutionLimits(),
        )
        self.assertEqual(
            timeout_result,
            (ExecutionStatus.EXECUTION_TIMED_OUT, "execution_timed_out"),
        )

        excessive_output = BackendResult(
            BackendResultStatus.COMPLETED,
            output_bytes=2048,
        )
        limits = ExecutionLimits(output_limit_bytes=1024)
        limited_result = classify_backend_result(
            excessive_output,
            limits,
        )
        serialized = json.dumps({
            "status": limited_result[0].value,
            "detail_code": limited_result[1],
        })
        self.assertEqual(
            limited_result,
            (
                ExecutionStatus.EXECUTION_FAILED,
                "backend_output_limit_exceeded",
            ),
        )
        self.assertNotIn("stdout", serialized)
        self.assertNotIn("stderr", serialized)

    def test_cleanup_failure_classifies_as_failure_without_execution(self):
        try:
            from .dynamic_analysis.execution import classify_backend_result
        except ImportError:
            from dynamic_analysis.execution import classify_backend_result

        result = classify_backend_result(
            BackendResult(
                BackendResultStatus.TIMED_OUT,
                cleanup_completed=False,
            ),
            ExecutionLimits(),
        )
        self.assertEqual(
            result,
            (ExecutionStatus.EXECUTION_FAILED, "backend_cleanup_incomplete"),
        )

    def test_test_fixture_events_are_not_reported_as_runtime(self):
        registry = RunCorrelationRegistry()
        coverage = CoverageReport()
        event = RuntimeEvent(
            run_id=registry.run_id,
            category=EventCategory.CRYPTO_OPERATION,
            operation="encrypt",
            algorithm="AES",
            provenance=EventProvenance.TEST_FIXTURE,
        )
        coverage.record_events((event,))
        self.assertEqual(
            coverage.observation_status,
            ObservationStatus.SYNTHETIC_EVENTS_OBSERVED,
        )
        self.assertEqual(
            coverage.event_provenance_counts,
            {"test_fixture": 1},
        )

    def test_temporary_workspace_is_removed_on_exit(self):
        with TemporaryWorkspace() as workspace:
            marker = workspace / "marker.txt"
            marker.write_text("fixture", encoding="utf-8")
            workspace_path = workspace
            self.assertTrue(marker.exists())
        self.assertFalse(workspace_path.exists())

    def test_backend_error_code_does_not_include_exception_message(self):
        try:
            from .dynamic_analysis import BackendExecutionError
        except ImportError:
            from dynamic_analysis import BackendExecutionError

        error = BackendExecutionError("password=very-sensitive")
        self.assertEqual(error.detail_code, "backend_error")
        self.assertNotIn("very-sensitive", str(error))

    def test_sensitive_source_metadata_and_backend_codes_are_rejected(self):
        registry = RunCorrelationRegistry()
        with self.assertRaises(ValueError):
            RuntimeEvent(
                run_id=registry.run_id,
                category=EventCategory.CRYPTO_OPERATION,
                operation="encrypt",
                source_file="src/ghp_abcdefghijklmnopqrstuvwxyz012345.py",
            )
        with self.assertRaises(ValueError):
            BackendResult(
                BackendResultStatus.FAILED,
                detail_code="password=very-secret-value",
            )


class StaticIsolationRegressionTests(unittest.TestCase):
    def test_static_entry_points_never_call_dynamic_execution(self):
        with patch.object(
            DynamicAnalysisController,
            "run",
            side_effect=AssertionError("static scan attempted dynamic execution"),
        ):
            audit_code("value = 1\n")
            with tempfile.TemporaryDirectory() as temporary_directory:
                root = Path(temporary_directory)
                (root / "app.py").write_text(
                    "value = 1\n",
                    encoding="utf-8",
                )
                scan_project(root)

    def test_runtime_fields_normalize_compatibly_with_audit_finding(self):
        try:
            from .audit_finding import normalize_finding
        except ImportError:
            from audit_finding import normalize_finding

        normalized = normalize_finding({
            "title": "Runtime observation",
            "category": "crypto_operation",
            "operation": "encrypt",
            "evidence_source": "runtime",
            "assessment_status": "not_assessed",
        })
        self.assertEqual(normalized.evidence_source, "runtime")
        self.assertEqual(normalized.operation, "encrypt")
        self.assertEqual(normalized.assessment_status, "not_assessed")


if __name__ == "__main__":
    unittest.main(verbosity=2)
