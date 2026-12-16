"""Static recognition of SHA-3 and SHAKE API usage around ML-KEM code."""

import ast
import re
from collections import defaultdict

try:
    from .fips203_mapping import get_mappings_by_requirement
    from .fips203_requirements import get_requirement
    from .mlkem_operation_analysis import (
        analyze_kpke_operations,
        analyze_mlkem_decaps,
        analyze_mlkem_encaps,
        analyze_mlkem_keygen,
    )
    from .scanner import get_import_bindings, resolve_imported_name
except ImportError:
    from fips203_mapping import get_mappings_by_requirement
    from fips203_requirements import get_requirement
    from mlkem_operation_analysis import (
        analyze_kpke_operations,
        analyze_mlkem_decaps,
        analyze_mlkem_encaps,
        analyze_mlkem_keygen,
    )
    from scanner import get_import_bindings, resolve_imported_name


FIPS203_HASH_REFERENCES = (
    "FIPS 203, Section 4.1 (Cryptographic Functions); "
    "Section 4.2 (General Algorithms)"
)
FIPS203_SHAKE_LENGTH_NOTE = (
    "Section 4.1 expresses SHAKE output lengths in bits; Section 4.2's "
    "XOF.Squeeze wrapper uses a byte count. Source API arguments are recorded "
    "without unit conversion or correctness judgments."
)

_HASH_APIS = {
    "hashlib.sha3_256": ("SHA3-256", "hash"),
    "hashlib.sha3_512": ("SHA3-512", "hash"),
    "hashlib.shake_128": ("SHAKE128", "xof"),
    "hashlib.shake_256": ("SHAKE256", "xof"),
    "Crypto.Hash.SHA3_256.new": ("SHA3-256", "hash"),
    "Crypto.Hash.SHA3_512.new": ("SHA3-512", "hash"),
    "Crypto.Hash.SHAKE128.new": ("SHAKE128", "xof"),
    "Crypto.Hash.SHAKE256.new": ("SHAKE256", "xof"),
}
_HASHLIB_NEW_NAMES = {
    "sha3256": ("SHA3-256", "hash"),
    "sha3512": ("SHA3-512", "hash"),
    "shake128": ("SHAKE128", "xof"),
    "shake256": ("SHAKE256", "xof"),
}
_XOF_OUTPUT_METHODS = frozenset({"digest", "read"})
_SCOPE_TYPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
_CONTROL_FLOW_TYPES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.With,
    ast.AsyncWith,
) + ((ast.Match,) if hasattr(ast, "Match") else ())


def _normalize_algorithm(value):
    return re.sub(r"[^a-z0-9]", "", value.lower())


def _hash_info(call, bindings):
    source_api = resolve_imported_name(call.func, bindings)
    if source_api in _HASH_APIS:
        algorithm, primitive_type = _HASH_APIS[source_api]
        return source_api, algorithm, primitive_type

    if source_api != "hashlib.new":
        return None

    algorithm_node = (
        call.args[0]
        if call.args
        else next(
            (
                keyword.value
                for keyword in call.keywords
                if keyword.arg == "name"
            ),
            None,
        )
    )
    if not isinstance(algorithm_node, ast.Constant):
        return None
    if not isinstance(algorithm_node.value, str):
        return None

    info = _HASHLIB_NEW_NAMES.get(
        _normalize_algorithm(algorithm_node.value),
    )
    if info is None:
        return None
    return source_api, info[0], info[1]


def _safe_argument_kind(node):
    if isinstance(node, ast.Constant):
        return "literal_" + type(node.value).__name__
    if isinstance(node, ast.Name):
        return "identifier"
    if isinstance(node, ast.Attribute):
        return "attribute"
    if isinstance(node, ast.Call):
        return "call"
    return "expression"


def _safe_arguments(call, omit_positions=()):
    arguments = []
    for index, node in enumerate(call.args):
        if index in omit_positions:
            continue
        arguments.append({
            "kind": "positional",
            "index": index,
            "value_kind": _safe_argument_kind(node),
        })
    for keyword in call.keywords:
        arguments.append({
            "kind": "keyword",
            "name": keyword.arg or "**",
            "value_kind": _safe_argument_kind(keyword.value),
        })
    return arguments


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
        current = _scope_for(current, parents, module)
    if module not in chain:
        chain.append(module)
    return chain


def _target_names(target):
    if isinstance(target, ast.Name):
        return (target.id,)
    if isinstance(target, (ast.Tuple, ast.List)):
        names = []
        for item in target.elts:
            names.extend(_target_names(item))
        return tuple(names)
    return ()


def _is_unconditional(node, scope, parents):
    current = parents.get(node)
    while current is not None and current is not scope:
        if isinstance(current, _CONTROL_FLOW_TYPES):
            return False
        current = parents.get(current)
    return current is scope


def _collect_assignments(tree, parents, module):
    values = defaultdict(list)
    bound_names = defaultdict(set)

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

        scope = _scope_for(node, parents, module)
        for target in targets:
            for name in _target_names(target):
                bound_names[scope].add(name)
                values[(scope, name)].append((
                    (node.lineno, node.col_offset),
                    value,
                    _is_unconditional(node, scope, parents),
                ))

    for assignments in values.values():
        assignments.sort(key=lambda item: item[0])
    return values, bound_names


def _assignment_before(name, position, scopes, values, bound_names):
    for scope in scopes:
        if name not in bound_names.get(scope, ()):
            continue
        candidates = [
            item for item in values.get((scope, name), ())
            if item[0] < position
        ]
        if not candidates or not candidates[-1][2]:
            return None
        return candidates[-1]
    return None


def _resolve_xof_object(
    receiver,
    target_call,
    bindings,
    scopes,
    values,
    bound_names,
    position,
    visited=None,
):
    if receiver is target_call:
        return True
    if not isinstance(receiver, ast.Name):
        return False
    if visited is None:
        visited = set()
    if receiver.id in visited:
        return False

    assignment = _assignment_before(
        receiver.id,
        position,
        scopes,
        values,
        bound_names,
    )
    if assignment is None:
        return False
    nested_visited = set(visited)
    nested_visited.add(receiver.id)
    return _resolve_xof_object(
        assignment[1],
        target_call,
        bindings,
        scopes,
        values,
        bound_names,
        assignment[0],
        nested_visited,
    )


def _xof_consumers(
    call,
    all_calls,
    parents,
    bindings,
    values,
    bound_names,
    module,
):
    consumers = []
    direct_parent = parents.get(call)
    if isinstance(direct_parent, ast.Attribute) and direct_parent.value is call:
        candidate = parents.get(direct_parent)
        if (
            isinstance(candidate, ast.Call)
            and candidate.func is direct_parent
            and direct_parent.attr in _XOF_OUTPUT_METHODS
        ):
            consumers.append(candidate)

    for candidate in all_calls:
        if not isinstance(candidate.func, ast.Attribute):
            continue
        if candidate.func.attr not in _XOF_OUTPUT_METHODS:
            continue
        receiver = candidate.func.value
        scope = _scope_for(candidate, parents, module)
        scopes = _scope_chain(scope, parents, module)
        if _resolve_xof_object(
            receiver,
            call,
            bindings,
            scopes,
            values,
            bound_names,
            (candidate.lineno, candidate.col_offset),
        ):
            if candidate not in consumers:
                consumers.append(candidate)
    consumers.sort(key=lambda item: (item.lineno, item.col_offset))
    return consumers


def _integer_literal(node):
    if isinstance(node, ast.Constant) and type(node.value) is int:
        return node.value
    if (
        isinstance(node, ast.UnaryOp)
        and isinstance(node.op, (ast.UAdd, ast.USub))
        and isinstance(node.operand, ast.Constant)
        and type(node.operand.value) is int
    ):
        value = node.operand.value
        return value if isinstance(node.op, ast.UAdd) else -value
    return None


def _resolve_length_value(
    node,
    call,
    parents,
    module,
    values,
    bound_names,
    visited=None,
):
    literal = _integer_literal(node)
    if literal is not None:
        return {"status": "literal", "value": literal}
    if isinstance(node, ast.Constant):
        return {
            "status": "literal",
            "value": None,
            "value_type": type(node.value).__name__,
        }
    if isinstance(node, ast.Name):
        if visited is None:
            visited = set()
        if node.id in visited:
            return {"status": "dynamic", "value": None}
        scope = _scope_for(call, parents, module)
        assignment = _assignment_before(
            node.id,
            (call.lineno, call.col_offset),
            _scope_chain(scope, parents, module),
            values,
            bound_names,
        )
        if assignment is None:
            return {"status": "dynamic", "value": None}
        nested_visited = set(visited)
        nested_visited.add(node.id)
        return _resolve_length_value(
            assignment[1],
            call,
            parents,
            module,
            values,
            bound_names,
            nested_visited,
        )
    return {"status": "dynamic", "value": None}


def _output_length(call, parents, module, values, bound_names):
    output_call = {
        "line": call.lineno,
        "column": call.col_offset + 1,
        "method": (
            call.func.attr
            if isinstance(call.func, ast.Attribute)
            else None
        ),
    }
    if any(keyword.arg is None for keyword in call.keywords):
        return {
            "status": "dynamic",
            "value": None,
            "argument": "**",
            "output_call": output_call,
        }
    if len(call.args) + len(call.keywords) > 1:
        return {
            "status": "dynamic",
            "value": None,
            "argument": "ambiguous",
            "output_call": output_call,
        }
    if call.args:
        argument = call.args[0]
        if isinstance(argument, ast.Starred):
            return {
                "status": "dynamic",
                "value": None,
                "argument": "*",
                "output_call": output_call,
            }
        result = _resolve_length_value(
            argument,
            call,
            parents,
            module,
            values,
            bound_names,
        )
        result["argument"] = "positional"
        result["output_call"] = output_call
        return result
    if call.keywords:
        keyword = call.keywords[0]
        result = _resolve_length_value(
            keyword.value,
            call,
            parents,
            module,
            values,
            bound_names,
        )
        result["argument"] = keyword.arg or "**"
        result["output_call"] = output_call
        return result
    return {
        "status": "missing",
        "value": None,
        "argument": None,
        "output_call": output_call,
    }


def _operation_contexts(source_code):
    operation_records = (
        analyze_mlkem_keygen(source_code)
        + analyze_mlkem_encaps(source_code)
        + analyze_mlkem_decaps(source_code)
        + analyze_kpke_operations(source_code)
    )
    return {
        (record["line"], record["column"] - 1): record["operation"]
        for record in operation_records
    }


def _lexical_context(call, parents):
    scope_names = []
    current = parents.get(call)
    while current is not None:
        if isinstance(current, _SCOPE_TYPES + (ast.ClassDef,)):
            scope_names.append(current.name)
        current = parents.get(current)

    joined = "".join(_normalize_algorithm(name) for name in scope_names)
    if "kpke" in joined:
        if "keygen" in joined or "keygeneration" in joined:
            return "K-PKE.KeyGen", "K-PKE", "qualified_lexical_scope"
        if "encrypt" in joined or "encryption" in joined:
            return "K-PKE.Encrypt", "K-PKE", "qualified_lexical_scope"
        if "decrypt" in joined or "decryption" in joined:
            return "K-PKE.Decrypt", "K-PKE", "qualified_lexical_scope"
        return "K-PKE", "K-PKE", "qualified_lexical_scope"
    if "mlkem" in joined:
        if "keygen" in joined or "keygeneration" in joined:
            return "ML-KEM.KeyGen", "ML-KEM", "qualified_lexical_scope"
        if "encaps" in joined:
            return "ML-KEM.Encaps", "ML-KEM", "qualified_lexical_scope"
        if "decaps" in joined:
            return "ML-KEM.Decaps", "ML-KEM", "qualified_lexical_scope"
        return "ML-KEM", "ML-KEM", "qualified_lexical_scope"
    return None, None, "unresolved"


def _context_for_call(call, parents, operation_contexts):
    current = parents.get(call)
    while current is not None:
        if isinstance(current, ast.Call):
            operation = operation_contexts.get(
                (current.lineno, current.col_offset),
            )
            if operation is not None:
                component = (
                    "K-PKE"
                    if operation.startswith("K-PKE.")
                    else "ML-KEM"
                )
                return operation, component, "ancestor_operation_call"
        current = parents.get(current)
    return _lexical_context(call, parents)


def _mapping_operations(requirement_ids, operation_context, sampling_context):
    operations = []
    for requirement_id in requirement_ids:
        for mapping in get_mappings_by_requirement(requirement_id):
            operation = mapping["operation"]
            if operation == operation_context or operation == "Hash and XOF operations":
                if operation not in operations:
                    operations.append(operation)
            elif (
                sampling_context
                and operation == "Randomness and sampling"
                and operation not in operations
            ):
                operations.append(operation)
    return operations


def _requirement_ids(context, sampling_context):
    if context is None:
        return []
    candidates = ["F203-HASH-001"]
    if sampling_context:
        candidates.append("F203-SAMPLE-001")
    return [
        requirement_id
        for requirement_id in candidates
        if (
            get_requirement(requirement_id) is not None
            and get_mappings_by_requirement(requirement_id)
        )
    ]


def analyze_mlkem_hash_usage(source_code):
    """Return safe source observations for recognized SHA3 and SHAKE APIs."""
    tree = ast.parse(source_code)
    bindings = get_import_bindings(tree)
    parents = _parents_by_node(tree)
    module = tree
    all_calls = sorted(
        (node for node in ast.walk(tree) if isinstance(node, ast.Call)),
        key=lambda node: (node.lineno, node.col_offset),
    )
    operation_contexts = _operation_contexts(source_code)
    values, bound_names = _collect_assignments(tree, parents, module)
    analyses = []
    seen = set()

    for call in all_calls:
        info = _hash_info(call, bindings)
        if info is None:
            continue
        api_identity, algorithm, primitive_type = info
        location = (call.lineno, call.col_offset, algorithm)
        if location in seen:
            continue
        seen.add(location)

        context, component, context_source = _context_for_call(
            call,
            parents,
            operation_contexts,
        )
        scope_names = []
        current = parents.get(call)
        while current is not None:
            if isinstance(current, _SCOPE_TYPES + (ast.ClassDef,)):
                scope_names.append(current.name)
            current = parents.get(current)
        scope_text = "".join(
            _normalize_algorithm(name)
            for name in scope_names
        )
        sampling_context = (
            context is not None
            and "sample" in scope_text
            and any(
                term in scope_text
                for term in ("ntt", "poly", "cbd")
            )
        )

        output_consumers = (
            _xof_consumers(
                call,
                all_calls,
                parents,
                bindings,
                values,
                bound_names,
                module,
            )
            if primitive_type == "xof"
            else []
        )
        output_info = []
        if primitive_type == "hash":
            output_info.append({
                "status": "not_applicable_fixed_output",
                "value": None,
                "argument": None,
            })
        elif not output_consumers:
            output_info.append({
                "status": "unresolved",
                "value": None,
                "argument": None,
            })
        else:
            for consumer in output_consumers:
                output_info.append(_output_length(
                    consumer,
                    parents,
                    module,
                    values,
                    bound_names,
                ))

        requirement_ids = _requirement_ids(context, sampling_context)
        source_api = ast.unparse(call.func)
        evidence = (
            f"Recognized {algorithm} API '{source_api}'. "
            + (
                f"Associated with {context} from {context_source}."
                if context is not None
                else "No ML-KEM or K-PKE context is statically established."
            )
            + " Input values are omitted; source recognition does not assess "
            "hash correctness, domain separation, or FIPS 203 compliance."
        )
        analyses.append({
            "category": "hash_xof",
            "component": component,
            "operation_context": context,
            "context_status": (
                "resolved" if context is not None else "unknown"
            ),
            "context_source": context_source,
            "api_identity": api_identity,
            "source_api": source_api,
            "algorithm": algorithm,
            "primitive_type": primitive_type,
            "line": call.lineno,
            "column": call.col_offset + 1,
            "arguments": _safe_arguments(
                call,
                omit_positions=(0,)
                if api_identity == "hashlib.new"
                else (),
            ),
            "output_lengths": output_info,
            "output_length_unit": (
                "source API; not normalized to FIPS 203 notation"
                if primitive_type == "xof"
                else "not_applicable"
            ),
            "requirement_ids": requirement_ids,
            "mapping_operations": _mapping_operations(
                requirement_ids,
                context,
                sampling_context,
            ),
            "fips203_references": (
                FIPS203_HASH_REFERENCES
                if context is not None
                else None
            ),
            "fips203_length_note": (
                FIPS203_SHAKE_LENGTH_NOTE
                if primitive_type == "xof"
                else None
            ),
            "fips203_assessment": "not_assessed",
            "evidence": evidence,
        })

    analyses.sort(key=lambda item: (item["line"], item["column"]))
    return analyses
