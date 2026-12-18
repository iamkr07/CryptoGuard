"""Explicit, reversible wrappers for a small allowlist of Python crypto APIs."""

import contextvars
import functools
import hashlib
import os
import random
import secrets
import sys
import threading
import types
from dataclasses import dataclass
from pathlib import Path

from .events import EventCategory, EventProvenance, RuntimeEvent
from .instrumentation import RuntimeInstrumentation


_SESSION_LOCK = threading.RLock()
_SENSITIVE_RANDOMNESS = contextvars.ContextVar(
    "cryptoguard_sensitive_randomness",
    default=False,
)
_IN_HOOK = contextvars.ContextVar("cryptoguard_in_hook", default=False)
_BYTE_TYPES = (bytes, bytearray, memoryview)
_CIPHER_ALGORITHMS = {
    "AES": "AES",
    "DES": "DES",
    "DES3": "3DES",
    "ARC4": "RC4",
}
_CIPHER_MODES = (
    ("ECB", "MODE_ECB"),
    ("CBC", "MODE_CBC"),
    ("CFB", "MODE_CFB"),
    ("OFB", "MODE_OFB"),
    ("CTR", "MODE_CTR"),
    ("GCM", "MODE_GCM"),
    ("CCM", "MODE_CCM"),
    ("XTS", "MODE_XTS"),
)


@dataclass(frozen=True)
class _Binding:
    owner: object
    attribute: str
    hook_name: str
    category: EventCategory
    operation: str
    event_factory: object


class InstrumentationLifecycleError(RuntimeError):
    """A hook could not be installed or safely restored."""


class InstrumentationSession:
    """Temporarily wrap explicitly registered callables, then restore them.

    Instrumentation is opt-in and only active inside this context manager.
    Wrappers call the original function unchanged; they publish only metadata
    from the fixed event schema and never retain call arguments or results.
    """

    def __init__(self, instrumentation, project_root=None):
        if not isinstance(instrumentation, RuntimeInstrumentation):
            raise TypeError("instrumentation must be RuntimeInstrumentation")
        self.instrumentation = instrumentation
        self.project_root = (
            Path(project_root).resolve()
            if project_root is not None
            else None
        )
        self._bindings = []
        self._installed = []
        self._active = False

    def add_call_hook(
        self,
        owner,
        attribute,
        hook_name,
        category,
        operation,
        event_factory,
    ):
        if self._active:
            raise RuntimeError("hooks cannot be added to an active session")
        if type(owner) not in (types.ModuleType, types.SimpleNamespace):
            raise TypeError("hook owner must be a module or SimpleNamespace")
        if not isinstance(attribute, str) or not attribute.isidentifier():
            raise ValueError("hook attribute is malformed")
        if not callable(event_factory):
            raise TypeError("event_factory must be callable")
        if any(
            binding.hook_name == hook_name
            or (
                binding.owner is owner
                and binding.attribute == attribute
            )
            for binding in self._bindings
        ):
            raise ValueError("duplicate instrumentation binding")
        original = getattr(owner, attribute, None)
        if not callable(original):
            self.instrumentation.mark_unsupported_api(hook_name)
            return False
        self._bindings.append(_Binding(
            owner,
            attribute,
            hook_name,
            category,
            operation,
            event_factory,
        ))
        return True

    def security_sensitive_randomness(self):
        """Mark randomness calls in this explicit region as security-sensitive."""
        return _SensitiveRandomnessScope()

    def _source_location(self):
        if self.project_root is None:
            return None, None
        try:
            frame = sys._getframe(2)
        except ValueError:
            return None, None
        try:
            source_path = Path(frame.f_code.co_filename).resolve()
            relative = source_path.relative_to(self.project_root)
            return relative.as_posix(), frame.f_lineno
        except (OSError, RuntimeError, ValueError):
            return None, None
        finally:
            del frame

    def _wrapper(self, binding, original):
        @functools.wraps(original)
        def wrapped(*args, **kwargs):
            if _IN_HOOK.get():
                try:
                    return original(*args, **kwargs)
                finally:
                    args = ()
                    kwargs = {}
            result = None
            try:
                source_file, source_line = self._source_location()
                operation_token = _IN_HOOK.set(True)
                try:
                    result = original(*args, **kwargs)
                finally:
                    _IN_HOOK.reset(operation_token)
                hook_token = _IN_HOOK.set(True)
                try:
                    try:
                        event = binding.event_factory(
                            args,
                            kwargs,
                            result,
                            source_file,
                            source_line,
                            self.instrumentation,
                            _SENSITIVE_RANDOMNESS.get(),
                        )
                    except (
                        AttributeError,
                        IndexError,
                        RuntimeError,
                        TypeError,
                        ValueError,
                    ):
                        self.instrumentation.record_failure(
                            "metadata_unavailable"
                        )
                        return result
                    if event is not None:
                        try:
                            self.instrumentation.publish(
                                binding.hook_name,
                                event,
                            )
                        except (RuntimeError, TypeError, ValueError):
                            self.instrumentation.record_failure(
                                "event_rejected"
                            )
                finally:
                    _IN_HOOK.reset(hook_token)
                return result
            finally:
                args = ()
                kwargs = {}
                result = None

        return wrapped

    def __enter__(self):
        if self._active:
            raise RuntimeError("instrumentation session is already active")
        _SESSION_LOCK.acquire()
        try:
            self._active = True
            for binding in self._bindings:
                original = getattr(binding.owner, binding.attribute)
                self.instrumentation.register_hook(
                    binding.hook_name,
                    binding.category,
                    binding.operation,
                )
                wrapper = self._wrapper(binding, original)
                try:
                    setattr(binding.owner, binding.attribute, wrapper)
                except (AttributeError, RuntimeError, TypeError):
                    self.instrumentation.unregister_hook(binding.hook_name)
                    raise
                self._installed.append((binding, original, wrapper))
            return self
        except (AttributeError, RuntimeError, TypeError, ValueError):
            self._restore(suppress_errors=True)
            self._active = False
            _SESSION_LOCK.release()
            raise InstrumentationLifecycleError(
                "instrumentation hook installation failed"
            ) from None

    def _restore(self, suppress_errors):
        restore_failed = False
        for binding, original, wrapper in reversed(self._installed):
            try:
                if getattr(binding.owner, binding.attribute) is wrapper:
                    setattr(binding.owner, binding.attribute, original)
                else:
                    restore_failed = True
                    self.instrumentation.record_failure("restore_conflict")
            except (AttributeError, RuntimeError, TypeError):
                restore_failed = True
                self.instrumentation.record_failure("restore_conflict")
            if binding.hook_name in self.instrumentation.active_hooks:
                self.instrumentation.unregister_hook(binding.hook_name)
        self._installed.clear()
        if restore_failed and not suppress_errors:
            raise InstrumentationLifecycleError(
                "instrumentation hook restoration failed"
            )

    def __exit__(self, exception_type, exception, traceback):
        del exception, traceback
        try:
            self._restore(suppress_errors=exception_type is not None)
        finally:
            self._active = False
            _SESSION_LOCK.release()
        return False


class _SensitiveRandomnessScope:
    def __enter__(self):
        self._token = _SENSITIVE_RANDOMNESS.set(True)
        return self

    def __exit__(self, _exception_type, _exception, _traceback):
        del _exception_type, _exception, _traceback
        _SENSITIVE_RANDOMNESS.reset(self._token)
        return False


def _argument(args, kwargs, index, names):
    for name in names:
        if name in kwargs:
            return kwargs[name]
    return args[index] if len(args) > index else None


def _byte_length(value):
    if type(value) not in _BYTE_TYPES:
        return None
    return len(value)


def _event(
    instrumentation,
    category,
    operation,
    algorithm="unknown",
    source_file=None,
    source_line=None,
    **metadata,
):
    return RuntimeEvent(
        run_id=instrumentation.run_id,
        category=category,
        operation=operation,
        algorithm=algorithm,
        source_file=source_file,
        source_line=source_line,
        provenance=EventProvenance.RUNTIME_WRAPPER,
        **metadata,
    )


def _hash_factory(algorithm):
    def build(args, kwargs, result, source_file, source_line, instrumentation, sensitive):
        del args, kwargs, result
        return _event(
            instrumentation,
            EventCategory.CRYPTO_OPERATION,
            "hash",
            algorithm=algorithm,
            source_file=source_file,
            source_line=source_line,
            security_sensitive=sensitive,
        )

    return build


def _hashlib_new_factory(args, kwargs, result, source_file, source_line, instrumentation, sensitive):
    name = _argument(args, kwargs, 0, ("name",))
    normalized = name.lower().replace("-", "").replace("_", "") if (
        type(name) is str
    ) else ""
    algorithm = {
        "md5": "MD5",
        "sha1": "SHA-1",
    }.get(normalized, "unknown")
    return _hash_factory(algorithm)(
        args,
        kwargs,
        result,
        source_file,
        source_line,
        instrumentation,
        sensitive,
    )


def _random_factory(source, output_kind):
    def build(args, kwargs, result, source_file, source_line, instrumentation, sensitive):
        output_length = None
        key_length_bits = None
        if output_kind == "bytes":
            output_length = _byte_length(result)
        elif output_kind == "hex":
            output_length = (
                len(result) // 2 if type(result) is str else None
            )
        elif output_kind == "bits":
            count = _argument(args, kwargs, 0, ("k",))
            if type(count) is int and count > 0:
                key_length_bits = count
        return _event(
            instrumentation,
            EventCategory.RANDOMNESS,
            "random",
            source_file=source_file,
            source_line=source_line,
            randomness_source=source,
            random_output_length_bytes=output_length,
            key_length_bits=key_length_bits,
            security_sensitive=sensitive,
        )

    return build


def _cipher_factory(module, algorithm):
    def build(args, kwargs, result, source_file, source_line, instrumentation, sensitive):
        del result, sensitive
        key = _argument(args, kwargs, 0, ("key",))
        mode_value = _argument(args, kwargs, 1, ("mode",))
        mode = None
        for candidate, constant_name in _CIPHER_MODES:
            constant = getattr(module, constant_name, None)
            if (
                type(mode_value) in (int, str)
                and type(constant) is type(mode_value)
                and mode_value == constant
            ):
                mode = candidate
                break

        iv_nonce = None
        for name in ("nonce", "iv", "IV"):
            if name in kwargs:
                iv_nonce = kwargs[name]
                break
        if iv_nonce is None and len(args) > 2:
            iv_nonce = args[2]
        iv_length = _byte_length(iv_nonce)
        key_length = _byte_length(key)

        tag_length = kwargs.get("mac_len")
        if type(tag_length) is not int or tag_length <= 0:
            tag_length = None

        is_authenticated_mode = mode in {"GCM", "CCM"}
        return _event(
            instrumentation,
            EventCategory.CRYPTO_OPERATION,
            "initialize",
            algorithm=algorithm,
            mode=mode,
            key_length_bits=key_length * 8 if key_length is not None else None,
            iv_nonce_length_bytes=iv_length,
            authentication=True if is_authenticated_mode else None,
            auth_tag_length_bytes=tag_length,
            key_correlation_id=(
                instrumentation.correlation_id_for(key, "key")
                if key_length is not None
                else None
            ),
            nonce_correlation_id=(
                instrumentation.correlation_id_for(iv_nonce, "nonce")
                if iv_length is not None
                else None
            ),
            source_file=source_file,
            source_line=source_line,
        )

    return build


def register_python_crypto_hooks(session):
    """Register stdlib hashlib and randomness APIs on an explicit session."""
    if not isinstance(session, InstrumentationSession):
        raise TypeError("session must be an InstrumentationSession")
    for attribute, algorithm in (("md5", "MD5"), ("sha1", "SHA-1")):
        session.add_call_hook(
            hashlib,
            attribute,
            "python.hashlib." + attribute,
            EventCategory.CRYPTO_OPERATION,
            "hash",
            _hash_factory(algorithm),
        )
    session.add_call_hook(
        hashlib,
        "new",
        "python.hashlib.new",
        EventCategory.CRYPTO_OPERATION,
        "hash",
        _hashlib_new_factory,
    )
    random_apis = (
        (random, "random", "random.random", "random.random", "scalar"),
        (random, "getrandbits", "random.getrandbits", "random.getrandbits", "bits"),
        (secrets, "token_bytes", "secrets.token_bytes", "secrets.token_bytes", "bytes"),
        (secrets, "token_hex", "secrets.token_hex", "secrets.token_hex", "hex"),
        (secrets, "randbelow", "secrets.randbelow", "secrets.randbelow", "scalar"),
        (os, "urandom", "os.urandom", "os.urandom", "bytes"),
    )
    for owner, attribute, hook_name, source, output_kind in random_apis:
        session.add_call_hook(
            owner,
            attribute,
            hook_name,
            EventCategory.RANDOMNESS,
            "random",
            _random_factory(source, output_kind),
        )
    session.instrumentation.mark_unsupported_api(
        "python.random.security_sensitive_dataflow"
    )


def register_pycryptodome_hooks(session, cipher_modules):
    """Register constructor wrappers for explicitly supplied PyCryptodome modules.

    The PyCryptodome dependency is optional and is never imported implicitly.
    Keys and IVs are inspected only for byte lengths and keyed, run-local IDs.
    """
    if not isinstance(session, InstrumentationSession):
        raise TypeError("session must be an InstrumentationSession")
    if not isinstance(cipher_modules, dict):
        raise TypeError("cipher_modules must be a mapping")
    for module_name, algorithm in _CIPHER_ALGORITHMS.items():
        module = cipher_modules.get(module_name)
        hook_name = "pycryptodome." + module_name.lower() + ".new"
        if module is None or not callable(getattr(module, "new", None)):
            session.instrumentation.mark_unsupported_api(hook_name)
            continue
        session.add_call_hook(
            module,
            "new",
            hook_name,
            EventCategory.CRYPTO_OPERATION,
            "initialize",
            _cipher_factory(module, algorithm),
        )
        session.instrumentation.mark_unsupported_api(
            hook_name + ".encrypt"
        )
        session.instrumentation.mark_unsupported_api(
            hook_name + ".decrypt"
        )


def register_pycryptodome_hash_hooks(session, hash_modules):
    """Register optional Crypto.Hash MD5/SHA1 constructor wrappers."""
    if not isinstance(session, InstrumentationSession):
        raise TypeError("session must be an InstrumentationSession")
    if not isinstance(hash_modules, dict):
        raise TypeError("hash_modules must be a mapping")
    for module_name, algorithm in (("MD5", "MD5"), ("SHA1", "SHA-1")):
        module = hash_modules.get(module_name)
        hook_name = "pycryptodome.hash." + module_name.lower() + ".new"
        if module is None or not callable(getattr(module, "new", None)):
            session.instrumentation.mark_unsupported_api(hook_name)
            continue
        session.add_call_hook(
            module,
            "new",
            hook_name,
            EventCategory.CRYPTO_OPERATION,
            "hash",
            _hash_factory(algorithm),
        )
