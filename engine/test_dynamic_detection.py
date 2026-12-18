import hashlib
import json
import random
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

try:
    from .audit_engine import (
        audit_code,
        audit_code_with_dynamic_analysis,
    )
    from .audit_finding import normalize_finding
    from .dynamic_analysis import (
        DynamicAnalysisController,
        DynamicAnalysisRequest,
        DynamicAnalysisResult,
        EventCategory,
        EventProvenance,
        ExecutionStatus,
        RunCorrelationRegistry,
        RuntimeEvent,
        RuntimeEventCollector,
        RuntimeInstrumentation,
        detect_runtime_events,
        register_pycryptodome_hash_hooks,
        register_pycryptodome_hooks,
        register_python_crypto_hooks,
    )
    from .dynamic_analysis.audit import (
        build_dynamic_audit_result,
        correlate_static_runtime_findings,
        format_dynamic_audit_report,
    )
    from .dynamic_analysis.hooks import InstrumentationSession
except ImportError:
    from audit_engine import audit_code, audit_code_with_dynamic_analysis
    from audit_finding import normalize_finding
    from dynamic_analysis import (
        DynamicAnalysisController,
        DynamicAnalysisRequest,
        DynamicAnalysisResult,
        EventCategory,
        EventProvenance,
        ExecutionStatus,
        RunCorrelationRegistry,
        RuntimeEvent,
        RuntimeEventCollector,
        RuntimeInstrumentation,
        detect_runtime_events,
        register_pycryptodome_hash_hooks,
        register_pycryptodome_hooks,
        register_python_crypto_hooks,
    )
    from dynamic_analysis.audit import (
        build_dynamic_audit_result,
        correlate_static_runtime_findings,
        format_dynamic_audit_report,
    )
    from dynamic_analysis.hooks import InstrumentationSession


def _runtime_event(registry, **fields):
    base = {
        "run_id": registry.run_id,
        "category": EventCategory.CRYPTO_OPERATION,
        "operation": "encrypt",
        "algorithm": "AES",
        "mode": "GCM",
        "iv_nonce_length_bytes": 12,
    }
    base.update(fields)
    return RuntimeEvent(**base)


def _no_event_factory(*args):
    del args
    return None


class RuntimeDetectionTests(unittest.TestCase):
    def setUp(self):
        self.registry = RunCorrelationRegistry()
        self.collector = RuntimeEventCollector(self.registry)

    def detect(self, events, verified=False):
        return detect_runtime_events(
            events,
            execution_verified=verified,
            correlation_registry=self.registry,
        )

    def test_detects_weak_algorithms_and_aes_ecb_with_existing_rule_ids(self):
        cases = (
            ("MD5", "hash", "CG003"),
            ("SHA-1", "hash", "CG004"),
            ("DES", "initialize", "CG005"),
            ("3DES", "initialize", "CG006"),
            ("RC4", "initialize", "CG007"),
        )
        events = [
            RuntimeEvent(
                run_id=self.registry.run_id,
                category=EventCategory.CRYPTO_OPERATION,
                operation=operation,
                algorithm=algorithm,
                provenance=EventProvenance.TEST_FIXTURE,
            )
            for algorithm, operation, _ in cases
        ]
        events.append(_runtime_event(
            self.registry,
            mode="ECB",
            provenance=EventProvenance.TEST_FIXTURE,
        ))
        report = self.detect(events, verified=True)

        self.assertEqual(
            {finding.rule_id for finding in report.findings},
            {"CG002", "CG003", "CG004", "CG005", "CG006", "CG007"},
        )
        self.assertTrue(all(
            finding.evidence_source == "synthetic"
            for finding in report.findings
        ))
        self.assertTrue(all(
            finding.severity == "HIGH" for finding in report.findings
        ))

    def test_insecure_randomness_requires_security_sensitive_use(self):
        non_sensitive = RuntimeEvent(
            run_id=self.registry.run_id,
            category=EventCategory.RANDOMNESS,
            operation="random",
            randomness_source="random.getrandbits",
            security_sensitive=False,
        )
        sensitive = RuntimeEvent(
            run_id=self.registry.run_id,
            category=EventCategory.RANDOMNESS,
            operation="random",
            randomness_source="random.getrandbits",
            security_sensitive=True,
            key_length_bits=256,
        )
        unknown = RuntimeEvent(
            run_id=self.registry.run_id,
            category=EventCategory.RANDOMNESS,
            operation="random",
            randomness_source="random",
        )

        report = self.detect((non_sensitive, sensitive, unknown))
        self.assertEqual(
            [finding.rule_id for finding in report.findings],
            ["CG008"],
        )
        self.assertEqual(
            report.unassessed_observations[0]["kind"],
            "randomness_use",
        )

    def test_secure_randomness_is_recorded_without_a_weakness_finding(self):
        event = RuntimeEvent(
            run_id=self.registry.run_id,
            category=EventCategory.RANDOMNESS,
            operation="random",
            randomness_source="secrets.token_bytes",
            random_output_length_bytes=32,
            security_sensitive=True,
        )
        report = self.detect((event,), verified=True)
        self.assertEqual(report.findings, ())
        self.assertEqual(
            report.secure_randomness_observations[0]["status"],
            "secure_api_observed",
        )
        self.assertEqual(
            report.secure_randomness_observations[0]["evidence_source"],
            "runtime",
        )

    def test_nonce_reuse_requires_same_run_key_nonce_algorithm_and_mode(self):
        key = b"fixture-key-0123456789abcdef"
        nonce = b"fixture-nonce"
        key_id = self.registry.correlation_id_for(key, "key")
        nonce_id = self.registry.correlation_id_for(nonce, "nonce")
        first = _runtime_event(
            self.registry,
            key_correlation_id=key_id,
            nonce_correlation_id=nonce_id,
        )
        second = _runtime_event(
            self.registry,
            key_correlation_id=self.registry.correlation_id_for(key, "key"),
            nonce_correlation_id=self.registry.correlation_id_for(
                nonce,
                "nonce",
            ),
        )
        self.collector.collect(first)
        self.collector.collect(second)

        report = self.detect(self.collector.snapshot(), verified=True)
        reuse = [finding for finding in report.findings if finding.rule_id == "CG002"]
        self.assertEqual(len(reuse), 1)
        self.assertEqual(reuse[0].evidence_source, "runtime")
        self.assertEqual(reuse[0].run_id, self.registry.run_id)

    def test_different_keys_or_nonces_do_not_trigger_reuse(self):
        shared_nonce = b"same-nonce!"
        records = (
            (b"first-key-123456", shared_nonce),
            (b"second-key-12345", shared_nonce),
        )
        for key, nonce in records:
            self.collector.collect(_runtime_event(
                self.registry,
                key_correlation_id=self.registry.correlation_id_for(
                    key,
                    "key",
                ),
                nonce_correlation_id=self.registry.correlation_id_for(
                    nonce,
                    "nonce",
                ),
            ))
        result = self.detect(self.collector.snapshot(), verified=True)
        self.assertFalse(any(
            finding.title.startswith("AES IV/nonce reuse")
            for finding in result.findings
        ))

    def test_unavailable_identity_is_unresolved_not_confirmed_reuse(self):
        events = (
            _runtime_event(self.registry),
            _runtime_event(self.registry),
        )
        report = self.detect(events, verified=True)
        self.assertFalse(any(
            finding.title.startswith("AES IV/nonce reuse")
            for finding in report.findings
        ))
        self.assertTrue(any(
            item["kind"] == "iv_nonce_reuse"
            and item["status"] == "unresolved"
            for item in report.unassessed_observations
        ))

    def test_authentication_verification_and_unknown_states_are_distinct(self):
        encrypted = _runtime_event(
            self.registry,
            operation="decrypt",
            mode="CBC",
        )
        no_auth = self.detect((encrypted,))
        self.assertEqual(no_auth.authentication_status, "not_observed")
        self.assertTrue(any(
            item["kind"] == "authentication_behavior"
            and item["status"] == "not_observed"
            for item in no_auth.unassessed_observations
        ))

        verified = RuntimeEvent(
            run_id=self.registry.run_id,
            category=EventCategory.AUTHENTICATION,
            operation="verify",
        )
        with_auth = self.detect((verified,))
        self.assertEqual(
            with_auth.authentication_status,
            "verification_observed",
        )

        configured = _runtime_event(
            self.registry,
            operation="initialize",
            mode="GCM",
            authentication=True,
            auth_tag_length_bytes=16,
        )
        config_report = self.detect((configured,))
        self.assertEqual(
            config_report.authentication_status,
            "authenticated_configuration_observed",
        )

    def test_finding_fields_normalize_and_keep_run_provenance(self):
        event = RuntimeEvent(
            run_id=self.registry.run_id,
            category=EventCategory.CRYPTO_OPERATION,
            operation="hash",
            algorithm="MD5",
            source_file="src/hash.py",
            source_line=7,
            provenance=EventProvenance.TEST_FIXTURE,
        )
        finding = self.detect((event,)).findings[0]
        normalized = normalize_finding(finding.to_dict())

        self.assertEqual(normalized.rule_id, "CG003")
        self.assertEqual(normalized.severity, "HIGH")
        self.assertEqual(normalized.file_path, "src/hash.py")
        self.assertEqual(normalized.line, 7)
        self.assertEqual(normalized.evidence_source, "synthetic")
        self.assertEqual(normalized.run_id, self.registry.run_id)
        self.assertEqual(normalized.observation_status, "observed")
        self.assertNotIn("actual-key", normalized.evidence)

    def test_detection_order_is_deterministic(self):
        events = [
            RuntimeEvent(
                run_id=self.registry.run_id,
                category=EventCategory.CRYPTO_OPERATION,
                operation="hash",
                algorithm="SHA-1",
                source_file="b.py",
                source_line=3,
                provenance=EventProvenance.TEST_FIXTURE,
            ),
            RuntimeEvent(
                run_id=self.registry.run_id,
                category=EventCategory.CRYPTO_OPERATION,
                operation="hash",
                algorithm="MD5",
                source_file="a.py",
                source_line=2,
                provenance=EventProvenance.TEST_FIXTURE,
            ),
        ]
        first = self.detect(events).to_dict()
        second = self.detect(events).to_dict()
        self.assertEqual(first, second)

    def test_detector_rejects_mixed_run_and_unvalidated_records(self):
        with self.assertRaises(ValueError):
            detect_runtime_events((
                RuntimeEvent(
                    run_id=self.registry.run_id,
                    category=EventCategory.CRYPTO_OPERATION,
                    operation="hash",
                    algorithm="MD5",
                ),
                RuntimeEvent(
                    run_id=RunCorrelationRegistry().run_id,
                    category=EventCategory.CRYPTO_OPERATION,
                    operation="hash",
                    algorithm="MD5",
                ),
            ))
        with self.assertRaises(TypeError):
            detect_runtime_events(({"algorithm": "MD5"},))


class InstrumentationHookTests(unittest.TestCase):
    def setUp(self):
        self.registry = RunCorrelationRegistry()
        self.collector = RuntimeEventCollector(self.registry)
        self.instrumentation = RuntimeInstrumentation(self.collector)

    def test_registered_hash_hook_preserves_result_and_restores_function(self):
        original = hashlib.sha1
        expected = original(b"harmless fixture")
        session = InstrumentationSession(
            self.instrumentation,
            project_root=Path(__file__).resolve().parents[1],
        )
        register_python_crypto_hooks(session)
        with session:
            result = hashlib.sha1(b"harmless fixture")
            self.assertEqual(result.digest(), expected.digest())
            self.assertIn("python.hashlib.sha1", self.instrumentation.active_hooks)
        self.assertIs(hashlib.sha1, original)
        self.assertEqual(self.instrumentation.active_hooks, ())
        self.assertIn("python.hashlib.sha1", self.instrumentation.registered_hooks)
        self.assertTrue(any(
            event.algorithm == "SHA-1" and event.source_line is not None
            for event in self.collector.snapshot()
        ))

    def test_duplicate_hook_bindings_are_rejected(self):
        fixture = SimpleNamespace(call=lambda value: value)
        session = InstrumentationSession(self.instrumentation)
        factory = _no_event_factory
        session.add_call_hook(
            fixture,
            "call",
            "fixture.call",
            EventCategory.CRYPTO_OPERATION,
            "hash",
            factory,
        )
        with self.assertRaises(ValueError):
            session.add_call_hook(
                fixture,
                "call",
                "fixture.call-again",
                EventCategory.CRYPTO_OPERATION,
                "hash",
                factory,
            )

    def test_unregistered_hook_and_duplicate_registry_names_are_rejected(self):
        self.instrumentation.register_hook(
            "fixture.hash",
            EventCategory.CRYPTO_OPERATION,
            "hash",
        )
        with self.assertRaises(ValueError):
            self.instrumentation.register_hook(
                "fixture.hash",
                EventCategory.CRYPTO_OPERATION,
                "hash",
            )
        self.instrumentation.unregister_hook("fixture.hash")
        with self.assertRaises(ValueError):
            self.instrumentation.unregister_hook("fixture.hash")

    def test_original_exception_is_preserved_and_not_reported_as_event(self):
        sentinel = ValueError("fixture failure")

        def fail():
            raise sentinel

        fixture = SimpleNamespace(call=fail)
        session = InstrumentationSession(self.instrumentation)
        session.add_call_hook(
            fixture,
            "call",
            "fixture.fail",
            EventCategory.CRYPTO_OPERATION,
            "hash",
            _no_event_factory,
        )
        with session:
            try:
                fixture.call()
            except ValueError as error:
                self.assertIs(error, sentinel)
            else:
                self.fail("wrapped callable did not raise")
        self.assertEqual(self.collector.snapshot(), ())
        self.assertIs(fixture.call, fail)

    def test_sensitive_inputs_are_not_retained_or_serialized_by_cipher_hook(self):
        key = b"fixture-only-key"
        nonce = b"fixture-nonce"
        returned_object = object()

        def cipher_new(actual_key, mode, iv=None):
            self.assertIs(actual_key, key)
            self.assertEqual(mode, 2)
            self.assertIs(iv, nonce)
            return returned_object

        aes_fixture = SimpleNamespace(
            new=cipher_new,
            MODE_ECB=1,
            MODE_CBC=2,
            MODE_CTR=3,
            MODE_GCM=4,
            MODE_CCM=5,
        )
        session = InstrumentationSession(
            self.instrumentation,
            project_root=Path(__file__).resolve().parents[1],
        )
        register_pycryptodome_hooks(session, {"AES": aes_fixture})
        with session:
            result = aes_fixture.new(key, 2, iv=nonce)

        event = self.collector.snapshot()[0]
        serialized = event.to_json()
        self.assertIs(result, returned_object)
        self.assertEqual(event.algorithm, "AES")
        self.assertEqual(event.mode, "CBC")
        self.assertEqual(event.key_length_bits, len(key) * 8)
        self.assertEqual(event.iv_nonce_length_bytes, len(nonce))
        self.assertEqual(
            event.key_correlation_id,
            self.registry.correlation_id_for(key, "key"),
        )
        self.assertNotIn(key.hex(), serialized)
        self.assertNotIn(nonce.hex(), serialized)
        self.assertIs(aes_fixture.new, cipher_new)

    def test_randomness_hook_marks_only_explicit_sensitive_region(self):
        original_getrandbits = random.getrandbits
        session = InstrumentationSession(self.instrumentation)
        register_python_crypto_hooks(session)
        with session:
            random.getrandbits(12)
            with session.security_sensitive_randomness():
                random.getrandbits(256)
        self.assertIs(random.getrandbits, original_getrandbits)
        records = [
            event for event in self.collector.snapshot()
            if event.randomness_source == "random.getrandbits"
        ]
        self.assertEqual(len(records), 2)
        self.assertEqual(
            [event.security_sensitive for event in records],
            [False, True],
        )
        detection = detect_runtime_events(
            records,
            execution_verified=True,
            correlation_registry=self.registry,
        )
        self.assertEqual([item.rule_id for item in detection.findings], ["CG008"])

    def test_optional_pycryptodome_hooks_record_unavailable_modules(self):
        session = InstrumentationSession(self.instrumentation)
        register_pycryptodome_hooks(session, {})
        register_pycryptodome_hash_hooks(session, {})
        self.assertIn("pycryptodome.aes.new", self.instrumentation.unsupported_apis)
        self.assertIn(
            "pycryptodome.hash.md5.new",
            self.instrumentation.unsupported_apis,
        )


class DynamicAuditIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.source = (
            "from Crypto.Cipher import AES\n"
            "cipher = AES.new(key, AES.MODE_ECB)\n"
        )
        self.static_result = audit_code(self.source, file_path="app.py")
        self.static_snapshot = json.dumps(self.static_result["findings"], sort_keys=True)

    def test_explicit_audit_integration_keeps_default_execution_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "app.py"
            target.write_text(self.source, encoding="utf-8")
            result = audit_code_with_dynamic_analysis(
                self.source,
                DynamicAnalysisRequest(
                    project_root=root,
                    target=target,
                    requested=True,
                    explicit_opt_in=True,
                ),
                file_path="app.py",
            )
        self.assertEqual(
            result["dynamic_analysis"]["coverage"]["execution_status"],
            ExecutionStatus.ISOLATION_UNAVAILABLE.value,
        )
        self.assertEqual(result["runtime_findings"], [])
        self.assertTrue(result["static_findings"])

    def test_synthetic_findings_are_separate_and_never_labeled_runtime(self):
        registry = RunCorrelationRegistry()
        coverage_result = DynamicAnalysisController().run(
            DynamicAnalysisRequest()
        )
        synthetic = RuntimeEvent(
            run_id=registry.run_id,
            category=EventCategory.CRYPTO_OPERATION,
            operation="initialize",
            algorithm="AES",
            mode="ECB",
            source_file="app.py",
            source_line=2,
            provenance=EventProvenance.TEST_FIXTURE,
        )
        dynamic_result = DynamicAnalysisResult(
            coverage=coverage_result.coverage,
            events=(synthetic,),
            correlation_registry=registry,
        )
        result = build_dynamic_audit_result(
            self.static_result,
            dynamic_result,
        )
        self.assertEqual(result["runtime_findings"], [])
        self.assertEqual(len(result["synthetic_findings"]), 1)
        self.assertEqual(
            result["synthetic_findings"][0]["evidence_source"],
            "synthetic",
        )
        self.assertEqual(
            json.dumps(self.static_result["findings"], sort_keys=True),
            self.static_snapshot,
        )

    def test_location_correlation_preserves_distinct_evidence_sources(self):
        # This is a correlation-helper fixture, not a runtime execution claim.
        registry = RunCorrelationRegistry()
        coverage = DynamicAnalysisController().run(
            DynamicAnalysisRequest()
        ).coverage
        coverage.isolation_available = True
        coverage.targets_attempted.append("app.py")
        coverage.transition(ExecutionStatus.EXECUTION_STARTED)
        coverage.transition(ExecutionStatus.EXECUTION_COMPLETED)
        static_finding = self.static_result["findings"][0]
        runtime_finding = {
            **static_finding,
            "evidence": "Runtime fixture: AES ECB constructor observed.",
            "evidence_source": "runtime",
            "run_id": registry.run_id,
            "observation_status": "observed",
        }
        correlation = correlate_static_runtime_findings(
            self.static_result["findings"],
            [runtime_finding],
            coverage,
        )
        self.assertEqual(
            correlation["correlations"][0]["status"],
            "same_rule_and_location",
        )
        self.assertEqual(correlation["static_runtime_status"][0]["status"],
                         "runtime_observed")
        self.assertNotEqual(
            self.static_result["findings"][0]["evidence"],
            runtime_finding["evidence"],
        )

    def test_no_runtime_match_is_reported_as_not_observed_not_disproved(self):
        coverage = DynamicAnalysisController().run(
            DynamicAnalysisRequest()
        ).coverage
        coverage.isolation_available = True
        coverage.targets_attempted.append("app.py")
        coverage.transition(ExecutionStatus.EXECUTION_STARTED)
        coverage.transition(ExecutionStatus.EXECUTION_COMPLETED)
        correlation = correlate_static_runtime_findings(
            self.static_result["findings"],
            (),
            coverage,
        )
        entry = correlation["static_runtime_status"][0]
        self.assertEqual(
            entry["status"],
            "not_observed_in_supplied_runtime_findings",
        )
        self.assertIn("not evidence", entry["note"])

    def test_report_contains_execution_limits_and_security_caveats(self):
        result = audit_code_with_dynamic_analysis(
            self.source,
            DynamicAnalysisRequest(),
            file_path="app.py",
        )
        report = format_dynamic_audit_report(result)
        self.assertIn("Dynamic analysis observes only executed", report)
        self.assertIn("No observed event does not establish safety", report)
        self.assertIn("FIPS validation", report)
        self.assertIn("Execution status: not_requested", report)

    def test_static_audit_output_and_finding_shape_remain_unchanged(self):
        normal = audit_code(self.source, file_path="app.py")
        self.assertEqual(normal, self.static_result)
        self.assertNotIn("run_id", normal["findings"][0])
        self.assertNotIn("observation_status", normal["findings"][0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
