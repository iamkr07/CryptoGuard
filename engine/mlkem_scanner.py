"""Recognize ML-KEM API usage without evaluating cryptographic correctness."""

import ast
import re
from collections import defaultdict


PARAMETER_SET_PATTERN = re.compile(r"mlkem(512|768|1024)", re.IGNORECASE)

OPERATION_NAMES = {
    "keygen": "KeyGen",
    "key_gen": "KeyGen",
    "generate_keypair": "KeyGen",
    "generate_key_pair": "KeyGen",
    "keypair": "KeyGen",
    "generate": "KeyGen",
    "encaps": "Encaps",
    "encapsulate": "Encaps",
    "encapsulation": "Encaps",
    "decaps": "Decaps",
    "decapsulate": "Decaps",
    "decapsulation": "Decaps",
}

PARAMETER_KEYWORDS = {
    "parameter",
    "parameters",
    "parameter_set",
    "param",
    "param_set",
    "variant",
    "algorithm",
}

_FUNCTION_SCOPE_TYPES = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.Lambda,
)
_SCOPE_TYPES = _FUNCTION_SCOPE_TYPES + (ast.ClassDef,)
_CONTROL_FLOW_TYPES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
) + ((ast.Match,) if hasattr(ast, "Match") else ())


def _import_bindings(tree):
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


def _target_names(target):
    if isinstance(target, ast.Name):
        return {target.id}
    if isinstance(target, (ast.Tuple, ast.List)):
        names = set()
        for item in target.elts:
            names.update(_target_names(item))
        return names
    return set()


def _parents_by_node(tree):
    parents = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parents[child] = parent
    return parents


def _scope_for(node, parents, module):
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
        parent = parents.get(current)
        if (
            isinstance(current, _FUNCTION_SCOPE_TYPES)
            and isinstance(parent, ast.ClassDef)
        ):
            current = _scope_for(parent, parents, module)
        else:
            current = _scope_for(current, parents, module)
    if module not in chain:
        chain.append(module)
    return chain


def _is_unconditional(node, scope, parents):
    current = parents.get(node)
    while current is not None and current is not scope:
        if isinstance(current, _CONTROL_FLOW_TYPES):
            return False
        current = parents.get(current)
    return current is scope


def _get_assignments(tree):
    parents = _parents_by_node(tree)
    values = defaultdict(list)
    bound_names = defaultdict(set)

    for scope in [tree] + [
        node for node in ast.walk(tree)
        if isinstance(node, _SCOPE_TYPES)
    ]:
        if not isinstance(scope, _FUNCTION_SCOPE_TYPES):
            continue
        parameters = list(scope.args.posonlyargs)
        parameters.extend(scope.args.args)
        parameters.extend(scope.args.kwonlyargs)
        if scope.args.vararg is not None:
            parameters.append(scope.args.vararg)
        if scope.args.kwarg is not None:
            parameters.append(scope.args.kwarg)
        bound_names[scope].update(parameter.arg for parameter in parameters)

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets = node.targets
            value = node.value
        elif isinstance(node, ast.AnnAssign):
            targets = (node.target,)
            value = node.value
        elif isinstance(node, ast.NamedExpr):
            targets = (node.target,)
            value = node.value
        else:
            continue

        scope = _scope_for(node, parents, tree)
        for target in targets:
            for name in _target_names(target):
                bound_names[scope].add(name)
                if value is not None:
                    values[(scope, name)].append((
                        (node.lineno, node.col_offset),
                        value,
                        _is_unconditional(node, scope, parents),
                    ))

    for entries in values.values():
        entries.sort(key=lambda item: item[0])

    return {
        "module": tree,
        "parents": parents,
        "values": values,
        "bound_names": bound_names,
    }


def _assignment_before(name, position, scopes, assignments):
    for scope in scopes:
        if name not in assignments["bound_names"].get(scope, ()):
            continue
        candidates = [
            item
            for item in assignments["values"].get((scope, name), ())
            if item[0] < position
        ]
        if not candidates or not candidates[-1][2]:
            return None
        return scope, candidates[-1]
    return None


def _is_mlkem_path(qualified_name):
    if not qualified_name:
        return False
    parts = qualified_name.split(".")
    for part in parts:
        normalized = re.sub(r"[^a-z0-9]", "", part.lower())
        if normalized == "mlkem":
            return True
    return (
        len(parts) >= 5
        and ".".join(parts[:4])
        == "cryptography.hazmat.primitives.asymmetric"
        and any(
            PARAMETER_SET_PATTERN.fullmatch(
                re.sub(r"[^a-z0-9]", "", part.lower())
            )
            for part in parts[4:]
        )
    )


def _resolve_name(node, bindings, variable_paths):
    if isinstance(node, ast.Name):
        return bindings.get(node.id) or variable_paths.get(node.id)
    if isinstance(node, ast.Attribute):
        parent = _resolve_name(node.value, bindings, variable_paths)
        return f"{parent}.{node.attr}" if parent else None
    if isinstance(node, ast.Call):
        return _resolve_name(node.func, bindings, variable_paths)
    return None


def _variable_paths(tree, bindings):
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
            value_path = _resolve_name(node.value, bindings, variable_paths)
            if not _is_mlkem_path(value_path):
                continue
            for target in targets:
                for name in _target_names(target):
                    if variable_paths.get(name) != value_path:
                        variable_paths[name] = value_path
                        changed = True
    return variable_paths


def _parameter_set_from_value(value):
    if not isinstance(value, str):
        return None
    normalized = re.sub(r"[^a-z0-9]", "", value.lower())
    match = PARAMETER_SET_PATTERN.fullmatch(normalized)
    if not match:
        return None
    return f"ML-KEM-{match.group(1)}"


def _parameter_set_from_path(qualified_name):
    if not qualified_name:
        return None
    for part in reversed(qualified_name.split(".")):
        parameter_set = _parameter_set_from_value(part)
        if parameter_set:
            return parameter_set
    return None


def _parameter_set_from_node(
    node,
    call,
    assignments,
    bindings,
):
    module = assignments["module"]
    parents = assignments["parents"]
    scope = _scope_for(call, parents, module)
    scopes = _scope_chain(scope, parents, module)
    position = (call.lineno, call.col_offset)
    visited = set()
    current = node

    while isinstance(current, ast.Name):
        parameter_set = _parameter_set_from_value(current.id)
        if parameter_set:
            return parameter_set
        parameter_set = _parameter_set_from_path(bindings.get(current.id))
        if parameter_set:
            return parameter_set
        if current.id in visited:
            return None
        visited.add(current.id)

        assignment = _assignment_before(
            current.id,
            position,
            scopes,
            assignments,
        )
        if assignment is None:
            return None
        scope, entry = assignment
        position, current = entry[0], entry[1]
        scopes = _scope_chain(scope, parents, module)

    if isinstance(current, ast.Constant):
        return _parameter_set_from_value(current.value)
    if isinstance(current, ast.Attribute):
        return _parameter_set_from_value(current.attr)
    return None


def _parameter_set_from_call(call, assignments, bindings, qualified_name):
    imported_parameter_set = _parameter_set_from_path(qualified_name)
    if imported_parameter_set:
        return imported_parameter_set

    nodes = []
    for keyword in call.keywords:
        if keyword.arg in PARAMETER_KEYWORDS:
            nodes.append(keyword.value)
    nodes.extend(call.args[:1])

    for node in nodes:
        parameter_set = _parameter_set_from_node(
            node,
            call,
            assignments,
            bindings,
        )
        if parameter_set:
            return parameter_set
    return None


def scan_mlkem_code(source_code):
    """Return informational findings for recognizable ML-KEM API calls.

    Findings indicate API-name recognition only. They are not vulnerability
    determinations and do not assess conformance to FIPS 203.
    """
    tree = ast.parse(source_code)
    bindings = _import_bindings(tree)
    variable_paths = _variable_paths(tree, bindings)
    assignments = _get_assignments(tree)
    findings = []

    calls = sorted(
        (node for node in ast.walk(tree) if isinstance(node, ast.Call)),
        key=lambda node: (node.lineno, node.col_offset),
    )
    for call in calls:
        qualified_name = _resolve_name(call.func, bindings, variable_paths)
        if not _is_mlkem_path(qualified_name):
            continue

        if isinstance(call.func, ast.Attribute):
            operation_name = call.func.attr
        elif isinstance(call.func, ast.Name):
            operation_name = qualified_name.rsplit(".", 1)[-1]
        else:
            continue

        operation = OPERATION_NAMES.get(operation_name.lower())
        if operation is None:
            continue

        parameter_set = _parameter_set_from_call(
            call,
            assignments,
            bindings,
            qualified_name,
        )
        parameter_evidence = (
            f" using {parameter_set}" if parameter_set else ""
        )
        findings.append({
            "rule_id": "MLKEM001",
            "category": "post-quantum-cryptography",
            "issue": f"Recognized ML-KEM {operation} API usage",
            "severity": "INFO",
            "line": call.lineno,
            "column": call.col_offset + 1,
            "api": qualified_name,
            "operation": operation,
            "parameter_set": parameter_set,
            "status": "recognized_api_usage",
            "evidence": (
                f"Recognized {operation} call to '{qualified_name}'"
                f"{parameter_evidence}. "
                "This name-based result does not assess security or "
                "FIPS 203 conformance."
            ),
            "requirement_checks": [],
            "fips203_assessment": "not_assessed",
        })

    return findings
