"""Static observations of randomness inputs at ML-KEM call sites.

Recognizing an API or source flow does not establish entropy quality or
FIPS 203 conformance.
"""

import ast
from collections import defaultdict

try:
    from .fips203_mapping import get_mappings_by_operation
    from .fips203_requirements import get_requirement
    from .mlkem_operation_analysis import (
        analyze_mlkem_encaps,
        analyze_mlkem_keygen,
    )
    from .scanner import (
        INSECURE_RANDOM_APIS,
        find_insecure_random_findings,
        get_import_bindings,
        resolve_imported_name,
    )
except ImportError:
    from fips203_mapping import get_mappings_by_operation
    from fips203_requirements import get_requirement
    from mlkem_operation_analysis import (
        analyze_mlkem_encaps,
        analyze_mlkem_keygen,
    )
    from scanner import (
        INSECURE_RANDOM_APIS,
        find_insecure_random_findings,
        get_import_bindings,
        resolve_imported_name,
    )


RANDOMNESS_REQUIREMENT_ID = "F203-RNG-001"

OPERATION_REQUIREMENT_IDS = {
    "ML-KEM.KeyGen": frozenset({
        "F203-KG-001",
        RANDOMNESS_REQUIREMENT_ID,
    }),
    "ML-KEM.Encaps": frozenset({
        "F203-ENC-002",
        RANDOMNESS_REQUIREMENT_ID,
    }),
}

SECURE_RANDOM_APIS = frozenset({
    "Crypto.Random.get_random_bytes",
    "os.urandom",
    "secrets.choice",
    "secrets.randbelow",
    "secrets.randbits",
    "secrets.token_bytes",
    "secrets.token_hex",
    "secrets.token_urlsafe",
})

RANDOM_INPUT_NAMES = {
    "ML-KEM.KeyGen": frozenset({
        "d",
        "entropy",
        "random",
        "random_bytes",
        "random_input",
        "random_seed",
        "randomness",
        "seed",
        "seed_material",
        "z",
    }),
    "ML-KEM.Encaps": frozenset({
        "coins",
        "coins_bytes",
        "entropy",
        "m",
        "random",
        "random_bytes",
        "random_input",
        "random_seed",
        "randomness",
        "seed",
        "seed_material",
    }),
}

_SCOPE_TYPES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
)

_CONTROL_FLOW_TYPES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
) + ((ast.Match,) if hasattr(ast, "Match") else ())


def _target_names(target):
    if isinstance(target, ast.Name):
        return (target.id,)
    if isinstance(target, (ast.Tuple, ast.List)):
        names = []
        for item in target.elts:
            names.extend(_target_names(item))
        return tuple(names)
    return ()


def _parents_by_node(tree):
    parents = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    return parents


def _enclosing_scope(node, parents, module):
    current = parents.get(node)
    while current is not None:
        if isinstance(current, _SCOPE_TYPES):
            return current
        current = parents.get(current)
    return module


def _scope_chain(scope, parents, module):
    chain = []
    current = scope
    while current is not None:
        chain.append(current)
        if current is module:
            break
        current = _enclosing_scope(current, parents, module)
    if module not in chain:
        chain.append(module)
    return chain


def _walk_scope(scope, include_control_flow=False):
    pending = [scope]
    while pending:
        node = pending.pop()
        yield node
        for child in reversed(list(ast.iter_child_nodes(node))):
            if isinstance(child, _SCOPE_TYPES):
                continue
            if (
                not include_control_flow
                and isinstance(child, _CONTROL_FLOW_TYPES)
            ):
                continue
            pending.append(child)


def _scope_assignments(scope):
    assignments = defaultdict(list)
    if isinstance(scope, _SCOPE_TYPES):
        parameters = list(scope.args.posonlyargs)
        parameters.extend(scope.args.args)
        parameters.extend(scope.args.kwonlyargs)
        if scope.args.vararg is not None:
            parameters.append(scope.args.vararg)
        if scope.args.kwarg is not None:
            parameters.append(scope.args.kwarg)
        for parameter in parameters:
            assignments[parameter.arg]

    for node in _walk_scope(scope, include_control_flow=True):
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, ast.AnnAssign):
            targets = (node.target,)
        elif isinstance(node, ast.NamedExpr):
            targets = (node.target,)
        else:
            continue
        for target in targets:
            for name in _target_names(target):
                assignments[name]

    for node in _walk_scope(scope):
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets = (node.target,)
            value = node.value
        elif isinstance(node, ast.NamedExpr):
            targets = (node.target,)
            value = node.value
        else:
            continue

        position = (node.lineno, node.col_offset)
        for target in targets:
            for name in _target_names(target):
                assignments[name].append((position, value))
    for values in assignments.values():
        values.sort(key=lambda item: item[0])
    return assignments


def _assignment_before(name, position, scope_chain, assignments_by_scope):
    for scope in scope_chain:
        assignments = assignments_by_scope.get(scope, {})
        if name not in assignments:
            continue
        candidates = [
            item for item in assignments.get(name, ())
            if item[0] < position
        ]
        if candidates:
            return candidates[-1]
        return None
    return None


def _random_api_status(node, bindings):
    api_name = resolve_imported_name(node.func, bindings)
    if api_name in SECURE_RANDOM_APIS:
        return "cryptographic_api_pattern", api_name
    if api_name in INSECURE_RANDOM_APIS:
        return "insecure_random_api", api_name
    return None, api_name


def _trace_input(
    node,
    bindings,
    scope_chain,
    assignments_by_scope,
    before_position,
    visited_names=None,
    flow="direct",
):
    if visited_names is None:
        visited_names = set()

    if _is_fixed_random_input_literal(node):
        return [{
            "status": "literal_input",
            "source_line": getattr(node, "lineno", None),
            "source_column": (
                node.col_offset + 1 if hasattr(node, "col_offset") else None
            ),
            "flow": flow,
        }]

    if isinstance(node, ast.Name):
        if node.id in visited_names:
            return [{
                "status": "unresolved_source",
                "source_line": node.lineno,
                "source_column": node.col_offset + 1,
                "flow": "dynamic",
            }]
        assigned = _assignment_before(
            node.id,
            before_position,
            scope_chain,
            assignments_by_scope,
        )
        if assigned is None:
            return [{
                "status": "unresolved_source",
                "source_line": node.lineno,
                "source_column": node.col_offset + 1,
                "flow": "dynamic",
            }]
        assignment_position, value = assigned
        nested_names = set(visited_names)
        nested_names.add(node.id)
        return _trace_input(
            value,
            bindings,
            scope_chain,
            assignments_by_scope,
            assignment_position,
            nested_names,
            "assignment",
        )

    if isinstance(node, ast.Constant):
        return [{
            "status": "literal_input",
            "source_line": node.lineno,
            "source_column": node.col_offset + 1,
            "flow": flow,
        }]

    if isinstance(node, ast.Call):
        status, api_name = _random_api_status(node, bindings)
        if status is not None:
            return [{
                "status": status,
                "api": api_name,
                "source_line": node.lineno,
                "source_column": node.col_offset + 1,
                "flow": flow,
            }]

        nested = []
        for child in ast.iter_child_nodes(node):
            if child is node.func:
                continue
            nested.extend(_trace_input(
                child,
                bindings,
                scope_chain,
                assignments_by_scope,
                (node.lineno, node.col_offset),
                set(visited_names),
                "derived",
            ))
        known_sources = [
            origin for origin in nested
            if origin["status"] in {
                "cryptographic_api_pattern",
                "insecure_random_api",
            }
        ]
        if known_sources:
            return known_sources
        return [{
            "status": "unresolved_source",
            "source_line": node.lineno,
            "source_column": node.col_offset + 1,
            "flow": "dynamic",
        }]

    nested = []
    for child in ast.iter_child_nodes(node):
        nested.extend(_trace_input(
            child,
            bindings,
            scope_chain,
            assignments_by_scope,
            before_position,
            set(visited_names),
            flow,
        ))
    if nested:
        return nested
    return [{
        "status": "unresolved_source",
        "source_line": getattr(node, "lineno", None),
        "source_column": (
            node.col_offset + 1 if hasattr(node, "col_offset") else None
        ),
        "flow": "dynamic",
    }]


def _contains_random_api(node, bindings):
    return any(
        isinstance(child, ast.Call)
        and _random_api_status(child, bindings)[0] is not None
        for child in ast.walk(node)
    )


def _is_parameter_set_literal(node):
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and "ml-kem-" in node.value.lower()
    )


def _looks_like_random_input(name, operation):
    normalized = (name or "").lower()
    if normalized in RANDOM_INPUT_NAMES[operation]:
        return True
    return any(
        token in normalized
        for token in ("seed", "random", "entropy", "coins")
    )


def _is_fixed_random_input_literal(node):
    if isinstance(node, ast.Constant):
        return (
            isinstance(node.value, (bytes, str))
            and len(node.value) == 32
        )
    if not isinstance(node, ast.BinOp) or not isinstance(node.op, ast.Mult):
        return False

    left, right = node.left, node.right
    if isinstance(left, ast.Constant) and isinstance(left.value, (bytes, str)):
        literal, count = left.value, right
    elif (
        isinstance(right, ast.Constant)
        and isinstance(right.value, (bytes, str))
    ):
        literal, count = right.value, left
    else:
        return False

    return (
        isinstance(count, ast.Constant)
        and isinstance(count.value, int)
        and not isinstance(count.value, bool)
        and len(literal) * count.value == 32
    )


def _standard_positional_role(operation, index):
    """Return FIPS 203's deterministic input role, not a generic arg guess."""
    if operation == "ML-KEM.KeyGen":
        return ("d", "z")[index] if index < 2 else None
    if operation == "ML-KEM.Encaps" and index == 1:
        return "m"
    return None


def _input_candidates(call, operation, bindings):
    candidates = []
    allowed_names = RANDOM_INPUT_NAMES[operation]
    has_parameter_set = any(
        _is_parameter_set_literal(argument)
        for argument in call.args
    )
    for keyword in call.keywords:
        if keyword.arg is None:
            candidates.append(("dynamic_keyword_inputs", keyword.value))
            continue
        keyword_name = (keyword.arg or "").lower()
        if (
            keyword_name in allowed_names
            or _looks_like_random_input(keyword_name, operation)
        ):
            candidates.append((keyword_name, keyword.value))

    for index, argument in enumerate(call.args):
        if isinstance(argument, ast.Starred):
            candidates.append((
                "dynamic_positional_inputs",
                argument.value,
            ))
            continue
        if operation == "ML-KEM.Encaps" and index == 0:
            continue
        if _is_parameter_set_literal(argument):
            continue
        role = (
            None
            if has_parameter_set
            else _standard_positional_role(operation, index)
        )
        if (
            role is not None
            and (
                _is_fixed_random_input_literal(argument)
                or (
                    isinstance(argument, ast.Name)
                    and (
                        argument.id.lower() == role
                        or _looks_like_random_input(
                            argument.id,
                            operation,
                        )
                    )
                )
            )
        ):
            candidates.append((role, argument))
            continue
        if _contains_random_api(argument, bindings):
            candidates.append(("random_input", argument))
        elif isinstance(argument, ast.Name) and _looks_like_random_input(
            argument.id,
            operation,
        ):
            candidates.append(("random_input", argument))
    return candidates


def _operation_records(source_code):
    return (
        analyze_mlkem_keygen(source_code)
        + analyze_mlkem_encaps(source_code)
    )


def _mapped_requirement_ids(operation):
    specific_id = {
        "ML-KEM.KeyGen": "F203-KG-001",
        "ML-KEM.Encaps": "F203-ENC-002",
    }.get(operation)
    if specific_id is None:
        return []

    mapped_ids = {
        mapping["requirement_id"]
        for mapping in get_mappings_by_operation(operation)
    }
    return [
        requirement_id
        for requirement_id in (specific_id, RANDOMNESS_REQUIREMENT_ID)
        if (
            requirement_id in OPERATION_REQUIREMENT_IDS.get(operation, ())
            and requirement_id in mapped_ids
            and get_requirement(requirement_id) is not None
        )
    ]


def _cg008_matches(origin, source_segment, findings):
    if origin["status"] != "insecure_random_api":
        return False
    expected_api_text = f"Python random API '{origin['api']}'"
    expected_call_text = (
        f"invoked as {source_segment}" if source_segment else None
    )
    return any(
        finding.get("rule_id") == "CG008"
        and finding.get("line") == origin["source_line"]
        and expected_api_text in finding.get("evidence", "")
        and (
            expected_call_text is None
            or expected_call_text in finding.get("evidence", "")
        )
        for finding in findings
    )


def _record_for_origin(
    operation_record,
    origin,
    roles,
    source_code,
    bindings,
    call_by_location,
    existing_findings,
):
    status = origin["status"]
    api_name = origin.get("api")
    origin_call = call_by_location.get((
        origin.get("source_line"),
        (origin.get("source_column") or 1) - 1,
    ))
    if (
        origin_call is not None
        and _random_api_status(origin_call, bindings)[1] != api_name
    ):
        origin_call = None
    source_segment = (
        ast.get_source_segment(source_code, origin_call)
        if origin_call is not None
        else None
    )
    cg008_reused = _cg008_matches(
        origin,
        source_segment,
        existing_findings,
    )

    if status == "insecure_random_api":
        issue_status = "insecure_random_source"
        severity = "HIGH"
        rule_id = "CG008"
        evidence = (
            f"Observed non-cryptographic random API '{api_name}' flowing "
            f"into {operation_record['operation']} input; seed and argument "
            "values are omitted."
        )
    elif status == "cryptographic_api_pattern":
        issue_status = "cryptographic_api_pattern_observed"
        severity = "INFO"
        rule_id = None
        evidence = (
            f"Observed API pattern '{api_name}' flowing into "
            f"{operation_record['operation']} input. The API name does not "
            "establish runtime entropy quality or FIPS 203 conformance."
        )
    elif status == "literal_input":
        issue_status = "literal_randomness_input"
        severity = "INFO"
        rule_id = None
        evidence = (
            f"A literal is supplied to a randomness-labelled "
            f"{operation_record['operation']} input; its contents are "
            "omitted. Test-vector or production use cannot be determined."
        )
    else:
        issue_status = "unresolved_randomness_source"
        severity = "INFO"
        rule_id = None
        evidence = (
            f"A randomness-labelled input to {operation_record['operation']} "
            "is visible, but its generating source is unresolved."
        )

    return {
        "category": "randomness",
        "component": "KEM",
        "operation": operation_record["operation"],
        "status": issue_status,
        "randomness_source_status": status,
        "source_api": api_name,
        "source_line": origin.get("source_line"),
        "source_column": origin.get("source_column"),
        "operation_line": operation_record["line"],
        "operation_column": operation_record["column"],
        "input_roles": sorted(set(roles)),
        "source_flows_to_multiple_inputs": len(set(roles)) > 1,
        "source_flow": origin["flow"],
        "parameter_set": operation_record["parameter_set"],
        "parameter_set_status": operation_record["parameter_set_status"],
        "rule_id": rule_id,
        "external_rule_id": rule_id,
        "existing_cg008_reused": cg008_reused,
        "report_as_new_finding": (
            rule_id == "CG008" and not cg008_reused
        ),
        "severity": severity,
        "requirement_ids": _mapped_requirement_ids(
            operation_record["operation"],
        ),
        "fips203_assessment": "not_assessed",
        "evidence": evidence,
    }


def analyze_mlkem_randomness(source_code):
    """Trace visible random-input patterns at recognized KeyGen/Encaps calls.

    Results are observations, not compliance findings. Inputs that an API
    keeps internal are marked not exposed, rather than treated as missing.
    """
    tree = ast.parse(source_code)
    bindings = get_import_bindings(tree)
    parents = _parents_by_node(tree)
    module = tree
    scope_nodes = {module}
    for node in ast.walk(tree):
        if isinstance(node, _SCOPE_TYPES):
            scope_nodes.add(node)
    assignments_by_scope = {
        scope: _scope_assignments(scope)
        for scope in scope_nodes
    }
    call_by_location = {
        (node.lineno, node.col_offset): node
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
    }
    operation_records = _operation_records(source_code)
    existing_findings = find_insecure_random_findings(source_code, tree)

    records = []
    seen = set()
    for operation_record in operation_records:
        operation_call = call_by_location.get((
            operation_record["line"],
            operation_record["column"] - 1,
        ))
        if operation_call is None:
            continue

        operation = operation_record["operation"]
        scope = _enclosing_scope(operation_call, parents, module)
        scope_chain = _scope_chain(scope, parents, module)
        candidates = _input_candidates(
            operation_call,
            operation,
            bindings,
        )
        if not candidates:
            key = (
                operation,
                operation_record["line"],
                operation_record["column"],
                "not_exposed_by_callsite",
            )
            if key not in seen:
                seen.add(key)
                records.append({
                    "category": "randomness",
                    "component": "KEM",
                    "operation": operation,
                    "status": "randomness_not_exposed_by_callsite",
                    "randomness_source_status": "not_exposed",
                    "source_api": None,
                    "source_line": None,
                    "source_column": None,
                    "operation_line": operation_record["line"],
                    "operation_column": operation_record["column"],
                    "input_roles": [],
                    "source_flows_to_multiple_inputs": False,
                    "source_flow": "not_visible",
                    "parameter_set": operation_record["parameter_set"],
                    "parameter_set_status": (
                        operation_record["parameter_set_status"]
                    ),
                    "rule_id": None,
                    "external_rule_id": None,
                    "existing_cg008_reused": False,
                    "report_as_new_finding": False,
                    "severity": "INFO",
                    "requirement_ids": _mapped_requirement_ids(operation),
                    "fips203_assessment": "not_assessed",
                    "evidence": (
                        f"No explicit randomness input is visible at this "
                        f"{operation} call site; the API may manage it "
                        "internally or hide it behind another component."
                    ),
                })
            continue

        grouped_origins = {}
        for role, expression in candidates:
            origins = _trace_input(
                expression,
                bindings,
                scope_chain,
                assignments_by_scope,
                (expression.lineno, expression.col_offset),
            )
            for origin in origins:
                identity = (
                    origin["status"],
                    origin.get("api"),
                    origin.get("source_line"),
                    origin.get("source_column"),
                    origin["flow"],
                )
                grouped_origins.setdefault(identity, (origin, set()))[1].add(
                    role,
                )

        for identity, (origin, roles) in grouped_origins.items():
            record_key = (
                operation,
                operation_record["line"],
                operation_record["column"],
                identity,
            )
            if record_key in seen:
                continue
            seen.add(record_key)
            record = _record_for_origin(
                operation_record,
                origin,
                roles,
                source_code,
                bindings,
                call_by_location,
                existing_findings,
            )
            records.append(record)

    records.sort(key=lambda record: (
        record["operation_line"],
        record["operation_column"],
        record["source_line"] or 0,
        record["source_column"] or 0,
        record["status"],
    ))
    return records
