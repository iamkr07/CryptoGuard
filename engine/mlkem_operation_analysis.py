"""Source-level KeyGen analysis for recognized ML-KEM API usage.

This module provides operation traceability only. Recognition does not verify
key-generation correctness, runtime key material, or FIPS 203 compliance.
"""

import ast
import re
from copy import deepcopy

try:
    from .fips203_mapping import get_mappings_by_operation
    from .fips203_requirements import get_requirement
    from .mlkem_scanner import (
        _get_assignments as _get_parameter_assignments,
        _parameter_set_from_call as _resolve_parameter_set,
        scan_mlkem_code,
    )
except ImportError:
    from fips203_mapping import get_mappings_by_operation
    from fips203_requirements import get_requirement
    from mlkem_scanner import (
        _get_assignments as _get_parameter_assignments,
        _parameter_set_from_call as _resolve_parameter_set,
        scan_mlkem_code,
    )


PARAMETER_REQUIREMENT_IDS = {
    "ML-KEM-512": "F203-PSET-512",
    "ML-KEM-768": "F203-PSET-768",
    "ML-KEM-1024": "F203-PSET-1024",
}

K_PKE_OPERATIONS = {
    "keygen": ("KeyGen", "K-PKE.KeyGen"),
    "key_gen": ("KeyGen", "K-PKE.KeyGen"),
    "generate_keypair": ("KeyGen", "K-PKE.KeyGen"),
    "generate_key_pair": ("KeyGen", "K-PKE.KeyGen"),
    "encrypt": ("Encrypt", "K-PKE.Encrypt"),
    "encryption": ("Encrypt", "K-PKE.Encrypt"),
    "pke_encrypt": ("Encrypt", "K-PKE.Encrypt"),
    "encrypt_pke": ("Encrypt", "K-PKE.Encrypt"),
    "decrypt": ("Decrypt", "K-PKE.Decrypt"),
    "decryption": ("Decrypt", "K-PKE.Decrypt"),
    "pke_decrypt": ("Decrypt", "K-PKE.Decrypt"),
    "decrypt_pke": ("Decrypt", "K-PKE.Decrypt"),
}

def _target_names(target):
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        names = []
        for item in target.elts:
            names.extend(_target_names(item))
        return names
    if isinstance(target, ast.Attribute):
        return [ast.unparse(target)]
    return []


def _argument_description(node):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return {
                "kind": "literal",
                "value_type": "str",
                "value": "literal string",
            }
        if isinstance(node.value, bytes):
            return {
                "kind": "literal",
                "value_type": "bytes",
                "value": "literal bytes",
            }
        if node.value is None:
            return {"kind": "literal", "value_type": "None", "value": "None"}
        return {
            "kind": "literal",
            "value_type": type(node.value).__name__,
            "value": f"literal {type(node.value).__name__}",
        }
    if isinstance(node, ast.Name):
        return {"kind": "name", "name": node.id}
    if isinstance(node, ast.Attribute):
        return {
            "kind": "attribute",
            "name": ast.unparse(node),
        }
    if isinstance(node, ast.Call):
        try:
            name = ast.unparse(node.func)
        except Exception:
            name = "unknown_call"
        return {"kind": "call", "name": name}
    if isinstance(node, ast.BinOp):
        return {"kind": "expression", "description": "binary expression"}
    if isinstance(node, ast.Lambda):
        return {"kind": "expression", "description": "lambda"}
    if isinstance(node, ast.IfExp):
        return {"kind": "expression", "description": "conditional expression"}
    return {"kind": "unknown", "description": "dynamic expression"}


def _extract_arguments(call):
    arguments = []
    for index, node in enumerate(call.args):
        description = _argument_description(node)
        value_kind = description.pop("kind")
        value_name = description.pop("name", None)
        value_type = description.pop("value_type", None)
        value_description = description.pop("description", None)
        argument = {
            "kind": "positional",
            "index": index,
            "value_kind": value_kind,
        }
        if value_name is not None:
            argument["value_name"] = value_name
        if value_type is not None:
            argument["value_type"] = value_type
        if value_description is not None:
            argument["value_description"] = value_description
        arguments.append(argument)
    for keyword in call.keywords:
        description = _argument_description(keyword.value)
        value_kind = description.pop("kind")
        value_name = description.pop("name", None)
        value_type = description.pop("value_type", None)
        value_description = description.pop("description", None)
        argument = {
            "kind": "keyword",
            "name": keyword.arg or "**",
            "value_kind": value_kind,
        }
        if value_name is not None:
            argument["value_name"] = value_name
        if value_type is not None:
            argument["value_type"] = value_type
        if value_description is not None:
            argument["value_description"] = value_description
        arguments.append(argument)
    return arguments


def _extract_safe_arguments(call):
    """Compatibility alias for the shared redacted argument description."""
    return _extract_arguments(call)


def _k_pke_import_bindings(tree):
    bindings = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local_name = alias.asname or alias.name.split(".", 1)[0]
                bindings[local_name] = (
                    alias.name if alias.asname else local_name
                )
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            if not node.module:
                continue
            for alias in node.names:
                if alias.name == "*":
                    continue
                bindings[alias.asname or alias.name] = (
                    f"{node.module}.{alias.name}"
                )
    return bindings


def _resolve_k_pke_path(node, bindings, variable_paths):
    if isinstance(node, ast.Name):
        return bindings.get(node.id) or variable_paths.get(node.id)
    if isinstance(node, ast.Attribute):
        parent = _resolve_k_pke_path(node.value, bindings, variable_paths)
        return f"{parent}.{node.attr}" if parent else None
    return None


def _k_pke_variable_paths(tree, bindings):
    variable_paths = {}
    assignments = [
        node for node in ast.walk(tree)
        if isinstance(node, (ast.Assign, ast.AnnAssign, ast.NamedExpr))
    ]

    changed = True
    while changed:
        changed = False
        for node in assignments:
            if isinstance(node, ast.Assign):
                targets = node.targets
            else:
                targets = [node.target]
            value_path = _resolve_k_pke_path(
                node.value,
                bindings,
                variable_paths,
            )
            if not value_path:
                continue
            for target in targets:
                for name in _target_names(target):
                    if variable_paths.get(name) != value_path:
                        variable_paths[name] = value_path
                        changed = True
    return variable_paths


def _is_k_pke_path(qualified_name):
    if not qualified_name:
        return False
    for part in qualified_name.split("."):
        normalized = re.sub(r"[^a-z0-9]", "", part.lower())
        if normalized in {"kpke", "kpkeinternal", "kpkeimplementation"}:
            return True
    return False


def _k_pke_requirement_ids(operation):
    requirement_ids = []
    for mapping in get_mappings_by_operation(operation):
        requirement_id = mapping["requirement_id"]
        if get_requirement(requirement_id) is None:
            raise ValueError(
                f"Mapping references unknown FIPS 203 requirement "
                f"{requirement_id!r}"
            )
        if requirement_id not in requirement_ids:
            requirement_ids.append(requirement_id)
    return requirement_ids


def _analyze_k_pke_operation(source_code):
    tree = ast.parse(source_code)
    bindings = _k_pke_import_bindings(tree)
    variable_paths = _k_pke_variable_paths(tree, bindings)
    assignments = _get_parameter_assignments(tree)
    analyses = []

    calls = sorted(
        (node for node in ast.walk(tree) if isinstance(node, ast.Call)),
        key=lambda node: (node.lineno, node.col_offset),
    )
    seen_locations = set()
    for call in calls:
        qualified_name = _resolve_k_pke_path(
            call.func,
            bindings,
            variable_paths,
        )
        if not _is_k_pke_path(qualified_name):
            continue

        operation_name = qualified_name.rsplit(".", 1)[-1].lower()
        operation_info = K_PKE_OPERATIONS.get(operation_name)
        if operation_info is None:
            continue

        location = (call.lineno, call.col_offset)
        if location in seen_locations:
            continue
        seen_locations.add(location)

        display_operation, mapping_operation = operation_info
        parameter_set = _resolve_parameter_set(
            call,
            assignments,
            bindings,
            qualified_name,
        )
        assigned_results, returned_directly = _assignment_results(
            tree,
            call,
        )
        source_api = ast.unparse(call.func)
        requirement_ids = _k_pke_requirement_ids(mapping_operation)

        analyses.append({
            "operation": mapping_operation,
            "operation_name": display_operation,
            "category": {
                "K-PKE.KeyGen": "internal_key_generation",
                "K-PKE.Encrypt": "internal_encryption",
                "K-PKE.Decrypt": "internal_decryption",
            }[mapping_operation],
            "component": "K-PKE",
            "status": "recognized_k_pke_operation",
            "parameter_set": parameter_set,
            "parameter_set_status": (
                "resolved" if parameter_set is not None else "unknown"
            ),
            "api": qualified_name,
            "source_api": source_api,
            "line": call.lineno,
            "column": call.col_offset + 1,
            "arguments": _extract_safe_arguments(call),
            "assigned_results": assigned_results,
            "returned_directly": returned_directly,
            "requirement_ids": requirement_ids,
            "fips203_assessment": "not_assessed",
            "evidence": (
                f"Recognized K-PKE.{display_operation} call to "
                f"'{source_api}'"
                + (
                    f" in {parameter_set} context"
                    if parameter_set is not None
                    else " with unresolved parameter-set context"
                )
                + ". This source-level recognition does not assess "
                "implementation correctness or FIPS 203 compliance."
            ),
        })

    return deepcopy(analyses)


def analyze_kpke_operations(source_code):
    """Analyze calls explicitly qualified by a K-PKE module or import path."""
    return _analyze_k_pke_operation(source_code)


_PRIMITIVE_OPERATIONS = {
    "ntt": ("ntt", "forward"),
    "forwardntt": ("ntt", "forward"),
    "nttforward": ("ntt", "forward"),
    "numbertheoretictransform": ("ntt", "forward"),
    "forwardnumbertheoretictransform": ("ntt", "forward"),
    "invntt": ("ntt", "inverse"),
    "inversentt": ("ntt", "inverse"),
    "nttinverse": ("ntt", "inverse"),
    "intt": ("ntt", "inverse"),
    "inversenumbertheoretictransform": ("ntt", "inverse"),
    "polyadd": ("polynomial_addition", "addition"),
    "polynomialadd": ("polynomial_addition", "addition"),
    "addpoly": ("polynomial_addition", "addition"),
    "addpolynomial": ("polynomial_addition", "addition"),
    "addpolynomials": ("polynomial_addition", "addition"),
    "polysub": ("polynomial_subtraction", "subtraction"),
    "polynomialsubtract": ("polynomial_subtraction", "subtraction"),
    "polynomialsubtraction": ("polynomial_subtraction", "subtraction"),
    "subpoly": ("polynomial_subtraction", "subtraction"),
    "subtractpoly": ("polynomial_subtraction", "subtraction"),
    "polymul": ("polynomial_multiplication", "multiplication"),
    "polynomialmultiply": ("polynomial_multiplication", "multiplication"),
    "multiplypoly": ("polynomial_multiplication", "multiplication"),
    "pointwisemul": ("polynomial_multiplication", "multiplication"),
    "pointwisemultiply": ("polynomial_multiplication", "multiplication"),
    "polyreduce": ("polynomial_reduction", "reduction"),
    "polynomialreduce": ("polynomial_reduction", "reduction"),
    "modreduce": ("polynomial_reduction", "reduction"),
    "modularreduce": ("polynomial_reduction", "reduction"),
    "barrettreduce": ("polynomial_reduction", "reduction"),
    "montgomeryreduce": ("polynomial_reduction", "reduction"),
    "polyencode": ("polynomial_encoding", "encoding"),
    "polynomialencode": ("polynomial_encoding", "encoding"),
    "byteencode": ("polynomial_encoding", "encoding"),
    "polydecode": ("polynomial_decoding", "decoding"),
    "polynomialdecode": ("polynomial_decoding", "decoding"),
    "bytedecode": ("polynomial_decoding", "decoding"),
}

_GENERIC_PRIMITIVE_NAMES = {
    "add": ("polynomial_addition", "addition"),
    "subtract": ("polynomial_subtraction", "subtraction"),
    "sub": ("polynomial_subtraction", "subtraction"),
    "multiply": ("polynomial_multiplication", "multiplication"),
    "mul": ("polynomial_multiplication", "multiplication"),
    "reduce": ("polynomial_reduction", "reduction"),
    "encode": ("polynomial_encoding", "encoding"),
    "decode": ("polynomial_decoding", "decoding"),
}


def _normalized_path_parts(qualified_name):
    return [
        re.sub(r"[^a-z0-9]", "", part.lower())
        for part in qualified_name.split(".")
    ]


def _primitive_context(qualified_name):
    parts = _normalized_path_parts(qualified_name)
    if any(part in {"kpke", "kpkeinternal", "kpkeimplementation"} for part in parts):
        return "K-PKE"
    if "mlkem" in parts:
        return "ML-KEM"
    return None


def _classify_primitive(qualified_name):
    parts = qualified_name.split(".")
    normalized_parts = _normalized_path_parts(qualified_name)
    context = _primitive_context(qualified_name)
    if context is None:
        return None

    final_name = normalized_parts[-1]
    classification = _PRIMITIVE_OPERATIONS.get(final_name)
    if classification:
        return classification

    polynomial_module = any(
        part in {"poly", "polynomial", "polynomials", "encoding", "codec"}
        for part in normalized_parts[:-1]
    )
    if polynomial_module and final_name in _GENERIC_PRIMITIVE_NAMES:
        return _GENERIC_PRIMITIVE_NAMES[final_name]
    return None


def _primitive_requirement_ids(category):
    mapping_operation = (
        "Polynomial arithmetic and NTT"
        if category in {
            "ntt",
            "polynomial_addition",
            "polynomial_subtraction",
            "polynomial_multiplication",
            "polynomial_reduction",
        }
        else "Polynomial encoding and decoding"
    )
    requirement_ids = []
    for mapping in get_mappings_by_operation(mapping_operation):
        requirement_id = mapping["requirement_id"]
        if category in {"polynomial_encoding", "polynomial_decoding"}:
            if requirement_id != "F203-VAL-001":
                continue
        if get_requirement(requirement_id) is None:
            raise ValueError(
                f"Mapping references unknown FIPS 203 requirement "
                f"{requirement_id!r}"
            )
        if requirement_id not in requirement_ids:
            requirement_ids.append(requirement_id)

    return requirement_ids


def analyze_mlkem_polynomial_operations(source_code):
    """Recognize explicitly ML-KEM/K-PKE-qualified NTT and polynomial APIs.

    This is name-based source analysis only; it does not verify mathematical
    behavior or standards conformance.
    """
    tree = ast.parse(source_code)
    bindings = _k_pke_import_bindings(tree)
    variable_paths = _k_pke_variable_paths(tree, bindings)
    assignments = _get_parameter_assignments(tree)
    analyses = []

    calls = sorted(
        (node for node in ast.walk(tree) if isinstance(node, ast.Call)),
        key=lambda node: (node.lineno, node.col_offset),
    )
    seen_locations = set()
    for call in calls:
        qualified_name = _resolve_k_pke_path(
            call.func,
            bindings,
            variable_paths,
        )
        if not qualified_name:
            continue
        context = _primitive_context(qualified_name)
        classification = _classify_primitive(qualified_name)
        if context is None or classification is None:
            continue

        location = (call.lineno, call.col_offset)
        if location in seen_locations:
            continue
        seen_locations.add(location)

        category, operation_name = classification
        parameter_set = _resolve_parameter_set(
            call,
            assignments,
            bindings,
            qualified_name,
        )
        assigned_results, returned_directly = _assignment_results(
            tree,
            call,
        )
        requirement_ids = _primitive_requirement_ids(category)
        source_api = ast.unparse(call.func)

        analyses.append({
            "operation": operation_name,
            "category": category,
            "component": context,
            "status": "recognized_primitive_api",
            "parameter_set": parameter_set,
            "parameter_set_status": (
                "resolved" if parameter_set is not None else "unknown"
            ),
            "api": qualified_name,
            "source_api": source_api,
            "line": call.lineno,
            "column": call.col_offset + 1,
            "arguments": _extract_safe_arguments(call),
            "assigned_results": assigned_results,
            "returned_directly": returned_directly,
            "requirement_ids": requirement_ids,
            "fips203_assessment": "not_assessed",
            "evidence": (
                f"Recognized {context} {category.replace('_', ' ')} "
                f"API call '{source_api}' at line {call.lineno}. "
                "Name-based recognition does not establish that the call "
                "implements FIPS 203 correctly, is constant-time, or is "
                "compliant."
            ),
        })

    return deepcopy(analyses)


def _assignment_results(tree, target_call):
    assigned_results = []
    returned_directly = False

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            if node.value is target_call:
                for target in node.targets:
                    for name in _target_names(target):
                        if name not in assigned_results:
                            assigned_results.append(name)
        elif isinstance(node, ast.AnnAssign):
            if (
                node.value is not None
                and node.value is target_call
            ):
                for name in _target_names(node.target):
                    if name not in assigned_results:
                        assigned_results.append(name)
        elif isinstance(node, ast.NamedExpr):
            if node.value is target_call:
                for name in _target_names(node.target):
                    if name not in assigned_results:
                        assigned_results.append(name)
        elif isinstance(node, ast.Return):
            if (
                node.value is not None
                and node.value is target_call
            ):
                returned_directly = True

    return assigned_results, returned_directly


def _keygen_requirement_ids(parameter_set):
    ids = []
    for mapping in get_mappings_by_operation("ML-KEM.KeyGen"):
        requirement_id = mapping["requirement_id"]
        if requirement_id not in ids:
            ids.append(requirement_id)

    parameter_requirement = PARAMETER_REQUIREMENT_IDS.get(parameter_set)
    if parameter_requirement and parameter_requirement not in ids:
        ids.append(parameter_requirement)

    return ids


def _encaps_requirement_ids(parameter_set):
    ids = []
    for mapping in get_mappings_by_operation("ML-KEM.Encaps"):
        requirement_id = mapping["requirement_id"]
        if requirement_id not in ids:
            ids.append(requirement_id)

    parameter_requirement = PARAMETER_REQUIREMENT_IDS.get(parameter_set)
    if parameter_requirement and parameter_requirement not in ids:
        ids.append(parameter_requirement)

    return ids


def _decaps_requirement_ids(parameter_set):
    ids = []
    for mapping in get_mappings_by_operation("ML-KEM.Decaps"):
        requirement_id = mapping["requirement_id"]
        if requirement_id not in ids:
            ids.append(requirement_id)

    parameter_requirement = PARAMETER_REQUIREMENT_IDS.get(parameter_set)
    if parameter_requirement and parameter_requirement not in ids:
        ids.append(parameter_requirement)

    return ids


def _public_key_input(call):
    public_key_names = {
        "public_key",
        "encapsulation_key",
        "ek",
    }
    for keyword in call.keywords:
        if keyword.arg and keyword.arg.lower() in public_key_names:
            description = _argument_description(keyword.value)
            if description["kind"] == "name":
                return {
                    "status": "resolved",
                    "kind": "name",
                    "name": description["name"],
                }
            if description["kind"] in {"attribute", "call"}:
                return {
                    "status": "partially_known",
                    "kind": description["kind"],
                    "name": description.get("name", "dynamic expression"),
                }
            return {
                "status": "resolved" if description["kind"] == "literal" else "unknown",
                "kind": description["kind"],
                "value": "literal public-key value",
            }

    if call.args:
        description = _argument_description(call.args[0])
        if description["kind"] == "name":
            return {
                "status": "resolved",
                "kind": "name",
                "name": description["name"],
            }
        if description["kind"] in {"attribute", "call"}:
            return {
                "status": "partially_known",
                "kind": description["kind"],
                "name": description.get("name", "dynamic expression"),
            }
        if description["kind"] == "literal":
            return {
                "status": "resolved",
                "kind": "literal",
                "value": "literal public-key value",
            }
        return {
            "status": "unknown",
            "kind": "unknown",
            "value": "dynamic public-key expression",
        }

    return {
        "status": "unknown",
        "kind": "missing",
        "value": "public-key argument not statically visible",
    }


def _encaps_result_targets(tree, target_call):
    assigned_results, returned_directly = _assignment_results(
        tree,
        target_call,
    )
    result_roles = {}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if node.value is not target_call:
            continue
        for target in node.targets:
            if isinstance(target, (ast.Tuple, ast.List)):
                names = _target_names(target)
                for index, name in enumerate(names):
                    normalized = name.lower().replace("-", "_")
                    if "cipher" in normalized or "ct" == normalized:
                        result_roles[name] = "ciphertext"
                    elif "secret" in normalized or "shared" in normalized:
                        result_roles[name] = "shared_secret"
                    else:
                        result_roles[name] = "unknown_output"

    return assigned_results, result_roles, returned_directly


def _named_or_expression_input(node, missing_description):
    description = _argument_description(node)
    if description["kind"] == "name":
        return {
            "status": "resolved",
            "kind": "name",
            "name": description["name"],
        }
    if description["kind"] in {"attribute", "call"}:
        return {
            "status": "partially_known",
            "kind": description["kind"],
            "name": description.get("name", "dynamic expression"),
        }
    if description["kind"] == "literal":
        return {
            "status": "resolved",
            "kind": "literal",
            "value": "literal value",
        }
    return {
        "status": "unknown",
        "kind": "unknown",
        "value": missing_description,
    }


def _decaps_inputs(call):
    private_key_names = {
        "private_key",
        "decapsulation_key",
        "dk",
        "secret_key",
    }
    ciphertext_names = {
        "ciphertext",
        "ciphertext_value",
        "ct",
    }

    private_key = None
    ciphertext = None

    for keyword in call.keywords:
        keyword_name = (keyword.arg or "").lower()
        if keyword_name in private_key_names:
            private_key = _named_or_expression_input(
                keyword.value,
                "dynamic private-key expression",
            )
        elif keyword_name in ciphertext_names:
            ciphertext = _named_or_expression_input(
                keyword.value,
                "dynamic ciphertext expression",
            )

    if call.args:
        if private_key is None:
            private_key = _named_or_expression_input(
                call.args[0],
                "dynamic private-key expression",
            )
        if ciphertext is None and len(call.args) > 1:
            ciphertext = _named_or_expression_input(
                call.args[1],
                "dynamic ciphertext expression",
            )

    if private_key is None:
        private_key = {
            "status": "unknown",
            "kind": "missing",
            "value": "private-key argument not statically visible",
        }
    if ciphertext is None:
        ciphertext = {
            "status": "unknown",
            "kind": "missing",
            "value": "ciphertext argument not statically visible",
        }

    return private_key, ciphertext


def _decaps_result_targets(tree, target_call):
    assigned_results, returned_directly = _assignment_results(
        tree,
        target_call,
    )
    result_roles = {}

    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        if node.value is not target_call:
            continue
        for target in node.targets:
            names = _target_names(target)
            for name in names:
                normalized = name.lower().replace("-", "_")
                if "shared" in normalized or "secret" in normalized:
                    result_roles[name] = "shared_secret"
                else:
                    result_roles[name] = "unknown_output"

    return assigned_results, result_roles, returned_directly


def analyze_mlkem_keygen(source_code):
    """Analyze recognized ML-KEM KeyGen calls in Python source.

    Returns independent source-level operation records; it does not modify or
    claim conformance for MLKEM001 findings.
    """
    tree = ast.parse(source_code)
    recognition_findings = scan_mlkem_code(source_code)
    keygen_locations = {
        (finding["line"], finding["column"] - 1)
        for finding in recognition_findings
        if finding["operation"] == "KeyGen"
    }
    recognized_findings = {
        (finding["line"], finding["column"] - 1): finding
        for finding in recognition_findings
        if finding["operation"] == "KeyGen"
    }

    analyses = []
    calls = sorted(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )
    for call in calls:
        location = (call.lineno, call.col_offset)
        if location not in keygen_locations:
            continue

        recognition = recognized_findings[location]
        parameter_set = recognition["parameter_set"]
        assigned_results, returned_directly = _assignment_results(
            tree,
            call,
        )
        requirements = _keygen_requirement_ids(parameter_set)
        try:
            source_api = ast.unparse(call.func)
        except Exception:
            source_api = recognition["api"]

        analyses.append({
            "operation": "ML-KEM.KeyGen",
            "category": "key_generation",
            "component": "KEM",
            "status": "recognized_keygen",
            "parameter_set": parameter_set,
            "parameter_set_status": (
                "resolved"
                if parameter_set is not None
                else "unknown"
            ),
            "api": recognition["api"],
            "source_api": source_api,
            "line": call.lineno,
            "column": call.col_offset + 1,
            "arguments": _extract_arguments(call),
            "assigned_results": assigned_results,
            "returned_directly": returned_directly,
            "requirement_ids": requirements,
            "fips203_assessment": "not_assessed",
            "evidence": (
                f"Recognized ML-KEM KeyGen call '{source_api}' "
                f"(resolved as '{recognition['api']}')"
                + (
                    f" for {parameter_set}"
                    if parameter_set is not None
                    else " with a dynamically unresolved parameter set"
                )
                + ". Source-level recognition does not assess key-generation "
                "correctness or FIPS 203 compliance."
            ),
        })

    return deepcopy(analyses)


def analyze_mlkem_encaps(source_code):
    """Analyze recognized ML-KEM Encaps calls without exposing key material."""
    tree = ast.parse(source_code)
    recognition_findings = scan_mlkem_code(source_code)
    encaps_locations = {
        (finding["line"], finding["column"] - 1)
        for finding in recognition_findings
        if finding["operation"] == "Encaps"
    }
    recognized_findings = {
        (finding["line"], finding["column"] - 1): finding
        for finding in recognition_findings
        if finding["operation"] == "Encaps"
    }

    analyses = []
    calls = sorted(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )
    for call in calls:
        location = (call.lineno, call.col_offset)
        if location not in encaps_locations:
            continue

        recognition = recognized_findings[location]
        parameter_set = recognition["parameter_set"]
        assigned_results, result_roles, returned_directly = (
            _encaps_result_targets(tree, call)
        )
        requirements = _encaps_requirement_ids(parameter_set)
        try:
            source_api = ast.unparse(call.func)
        except Exception:
            source_api = recognition["api"]

        analyses.append({
            "operation": "ML-KEM.Encaps",
            "category": "encapsulation",
            "component": "KEM",
            "status": "recognized_encaps",
            "parameter_set": parameter_set,
            "parameter_set_status": (
                "resolved"
                if parameter_set is not None
                else "unknown"
            ),
            "api": recognition["api"],
            "source_api": source_api,
            "line": call.lineno,
            "column": call.col_offset + 1,
            "arguments": _extract_arguments(call),
            "public_key_input": _public_key_input(call),
            "assigned_results": assigned_results,
            "result_roles": result_roles,
            "returned_directly": returned_directly,
            "requirement_ids": requirements,
            "fips203_assessment": "not_assessed",
            "evidence": (
                f"Recognized ML-KEM Encaps call '{source_api}' "
                f"(resolved as '{recognition['api']}')"
                + (
                    f" for {parameter_set}"
                    if parameter_set is not None
                    else " with a dynamically unresolved parameter set"
                )
                + ". This analysis distinguishes ML-KEM.Encaps from "
                "internal K-PKE.Encrypt and does not assess runtime "
                "correctness or FIPS 203 compliance."
            ),
        })

    return deepcopy(analyses)


def analyze_mlkem_decaps(source_code):
    """Analyze recognized ML-KEM Decaps calls without exposing key material."""
    tree = ast.parse(source_code)
    recognition_findings = scan_mlkem_code(source_code)
    decaps_locations = {
        (finding["line"], finding["column"] - 1)
        for finding in recognition_findings
        if finding["operation"] == "Decaps"
    }
    recognized_findings = {
        (finding["line"], finding["column"] - 1): finding
        for finding in recognition_findings
        if finding["operation"] == "Decaps"
    }

    analyses = []
    calls = sorted(
        (
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
        ),
        key=lambda node: (node.lineno, node.col_offset),
    )
    for call in calls:
        location = (call.lineno, call.col_offset)
        if location not in decaps_locations:
            continue

        recognition = recognized_findings[location]
        parameter_set = recognition["parameter_set"]
        private_key, ciphertext = _decaps_inputs(call)
        assigned_results, result_roles, returned_directly = (
            _decaps_result_targets(tree, call)
        )
        requirements = _decaps_requirement_ids(parameter_set)
        try:
            source_api = ast.unparse(call.func)
        except Exception:
            source_api = recognition["api"]

        analyses.append({
            "operation": "ML-KEM.Decaps",
            "category": "decapsulation",
            "component": "KEM",
            "status": "recognized_decaps",
            "parameter_set": parameter_set,
            "parameter_set_status": (
                "resolved"
                if parameter_set is not None
                else "unknown"
            ),
            "api": recognition["api"],
            "source_api": source_api,
            "line": call.lineno,
            "column": call.col_offset + 1,
            "arguments": _extract_arguments(call),
            "private_key_input": private_key,
            "ciphertext_input": ciphertext,
            "assigned_results": assigned_results,
            "result_roles": result_roles,
            "returned_directly": returned_directly,
            "requirement_ids": requirements,
            "fips203_assessment": "not_assessed",
            "evidence": (
                f"Recognized ML-KEM Decaps call '{source_api}' "
                f"(resolved as '{recognition['api']}')"
                + (
                    f" for {parameter_set}"
                    if parameter_set is not None
                    else " with a dynamically unresolved parameter set"
                )
                + ". This analysis distinguishes ML-KEM.Decaps from "
                "internal K-PKE.Decrypt and does not assess runtime "
                "correctness or FIPS 203 compliance."
            ),
        })

    return deepcopy(analyses)
