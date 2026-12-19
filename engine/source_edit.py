"""Generate narrowly scoped, source-bound edits for verified findings."""

import ast
import copy
import hashlib
import io
import json
import tokenize
from pathlib import Path, PurePosixPath, PureWindowsPath

try:
    from .audit_engine import audit_code
    from .audit_finding import redact_sensitive_text
    from .scanner import (
        INSECURE_RANDOM_APIS,
        get_import_bindings,
        resolve_imported_name,
    )
except ImportError:
    from audit_engine import audit_code
    from audit_finding import redact_sensitive_text
    from scanner import (
        INSECURE_RANDOM_APIS,
        get_import_bindings,
        resolve_imported_name,
    )


_MAX_SOURCE_BYTES = 2 * 1024 * 1024
_SUPPORTED_API = "random.getrandbits"
_MLKEM_SOURCE_MARKERS = (
    "fips 203",
    "fips203",
    "k_pke",
    "kpke",
    "ml-kem",
    "ml_kem",
    "mlkem",
)
_FINDING_FIELDS = (
    "rule_id",
    "title",
    "severity",
    "category",
    "file_path",
    "line",
    "column",
    "evidence",
    "explanation",
    "remediation",
    "fips203_requirement_ids",
    "fips203_references",
    "assessment_status",
    "review_status",
    "confidence",
    "evidence_source",
    "finding_type",
    "api",
    "mode",
    "library_version",
    "operation",
    "parameter_set",
)


def generate_source_edits(project_root, findings):
    """Return safe source edits and manual-review reasons keyed by finding index."""
    root = Path(project_root).expanduser().resolve()
    line_groups = {}
    for index, finding in enumerate(findings):
        if not isinstance(finding, dict):
            continue
        file_path = finding.get("file_path")
        line = finding.get("line")
        if (
            not isinstance(file_path, str)
            or isinstance(line, bool)
            or not isinstance(line, int)
        ):
            if finding.get("rule_id") == "CG008":
                line_groups.setdefault((None, None), []).append(
                    (
                        index,
                        "The finding has no validated workspace-relative "
                        "source path and line.",
                    )
                )
            continue
        key = (file_path, line)
        line_groups.setdefault(key, []).append(index)

    results = {}
    source_cache = {}
    audit_cache = {}
    for (file_path, line), indices in line_groups.items():
        if file_path is None:
            for index, reason in indices:
                results[index] = {"source_edit": None, "reason": reason}
            continue
        cg008_indices = [
            index for index in indices
            if findings[index].get("rule_id") == "CG008"
        ]
        if not cg008_indices:
            continue
        if len(indices) != 1 or len(cg008_indices) != 1:
            for index in cg008_indices:
                results[index] = {
                    "source_edit": None,
                    "reason": (
                        "Multiple findings share this source line, so a "
                        "single non-overlapping edit cannot be established."
                    ),
                }
            continue

        index = cg008_indices[0]
        finding = findings[index]
        reason = _finding_ineligibility(finding)
        if reason:
            results[index] = {"source_edit": None, "reason": reason}
            continue

        source_info = source_cache.get(file_path)
        if source_info is None:
            try:
                source_info = _read_workspace_source(root, file_path)
            except (OSError, ValueError):
                source_info = None
            source_cache[file_path] = source_info
        if source_info is None:
            results[index] = {
                "source_edit": None,
                "reason": (
                    "The source file is unavailable, outside the workspace, "
                    "or not a canonical workspace-relative path."
                ),
            }
            continue

        raw_source, source = source_info
        if len(raw_source) > _MAX_SOURCE_BYTES:
            results[index] = {
                "source_edit": None,
                "reason": "The source file exceeds the safe preview size limit.",
            }
            continue
        try:
            tree = ast.parse(source, filename=file_path)
        except SyntaxError:
            results[index] = {
                "source_edit": None,
                "reason": "The current source no longer parses as Python.",
            }
            continue

        current_findings = audit_cache.get(file_path)
        if current_findings is None:
            current_findings = audit_code(
                source,
                file_path=file_path,
            )["findings"]
            audit_cache[file_path] = current_findings
        matches = [
            item for item in current_findings
            if _same_finding_snapshot(finding, item)
        ]
        if len(matches) != 1:
            results[index] = {
                "source_edit": None,
                "reason": (
                    "The finding evidence does not uniquely match the current "
                    "source snapshot; rerun the audit before considering a fix."
                ),
            }
            continue

        edit, reason = _build_getrandbits_edit(
            root,
            file_path,
            line,
            finding,
            raw_source,
            source,
            tree,
        )
        results[index] = {"source_edit": edit, "reason": reason}

    return results


def _finding_ineligibility(finding):
    if finding.get("api") != _SUPPORTED_API:
        return (
            "Automatic edits currently support only random.getrandbits; "
            "other randomness APIs remain manual-review-only."
        )
    if finding.get("evidence_source") != "static":
        return "Only static findings can produce source edits."
    if (
        finding.get("fips203_requirement_ids")
        or finding.get("fips203_references")
        or finding.get("assessment_status") is not None
        or finding.get("operation") is not None
        or finding.get("category") == "randomness"
    ):
        return (
            "FIPS 203-linked or otherwise assessed ML-KEM randomness remains "
            "manual-review-only."
        )
    line = finding.get("line")
    if isinstance(line, bool) or not isinstance(line, int) or line < 1:
        return "The finding has no validated source line."
    if not finding.get("file_path"):
        return "The finding has no workspace-relative source file."
    return None


def _read_workspace_source(root, file_path):
    if (
        not isinstance(file_path, str)
        or not file_path
        or "\\" in file_path
        or "\0" in file_path
    ):
        raise ValueError("non-canonical source path")
    relative = PurePosixPath(file_path)
    windows_relative = PureWindowsPath(file_path)
    if (
        relative.is_absolute()
        or windows_relative.is_absolute()
        or windows_relative.drive
        or any(part in {"", ".", ".."} for part in relative.parts)
        or relative.as_posix() != file_path
    ):
        raise ValueError("non-canonical source path")

    candidate = root.joinpath(*relative.parts)
    if candidate.is_symlink():
        raise ValueError("symbolic-link sources are not supported")
    resolved = candidate.resolve(strict=True)
    if not _is_within(root, resolved):
        raise ValueError("source path escapes the workspace")
    if resolved.relative_to(root).as_posix() != file_path:
        raise ValueError("source path is not canonical")

    raw_source = resolved.read_bytes()
    if len(raw_source) > _MAX_SOURCE_BYTES:
        return raw_source, ""
    source = raw_source.decode("utf-8", errors="strict")
    return raw_source, source


def _workspace_ancestors(directory, root):
    current = directory
    while True:
        yield current
        if current == root:
            return
        try:
            current = current.parent
        except OSError:
            return
        if not _is_within(root, current):
            return


def _is_within(root, candidate):
    try:
        candidate.relative_to(root)
        return True
    except ValueError:
        return False


def _same_finding_snapshot(expected, current):
    return all(
        expected.get(field) == current.get(field)
        for field in _FINDING_FIELDS
    )


def _build_getrandbits_edit(
    root,
    file_path,
    line,
    finding,
    raw_source,
    source,
    tree,
):
    if not source or not raw_source:
        return None, "The source snapshot is empty or unavailable."

    bindings = get_import_bindings(tree)
    imports = {"random": [], "secrets": []}
    for statement in tree.body:
        if isinstance(statement, ast.Import):
            for alias in statement.names:
                local_name = alias.asname or alias.name.split(".", 1)[0]
                if local_name in imports:
                    if alias.asname is not None or alias.name != local_name:
                        return None, (
                            "Aliased randomness-module imports are not "
                            "supported for automatic edits."
                        )
                    imports[local_name].append(statement)
        elif isinstance(statement, ast.ImportFrom):
            if statement.module in imports:
                return None, (
                    "Direct imports from random or secrets are not supported "
                    "for automatic edits."
                )
            for alias in statement.names:
                if (alias.asname or alias.name) in imports:
                    return None, (
                        "An import may shadow the required standard-library "
                        "module names."
                    )

    if any(len(imports[name]) != 1 for name in imports):
        return None, (
            "A single, explicit module-level `import random` and `import "
            "secrets` are required; import insertion is not inferred."
        )

    if any(imports[name][0].lineno >= line for name in imports):
        return None, (
            "Both standard-library modules must be imported before the "
            "finding line."
        )

    if _has_module_name_shadowing(tree):
        return None, (
            "The random or secrets module name may be shadowed or rebound."
        )

    if _has_local_stdlib_shadow(root, file_path):
        return None, (
            "A workspace module may shadow Python's random or secrets "
            "standard-library module."
        )
    if any(marker in source.lower() for marker in _MLKEM_SOURCE_MARKERS):
        return None, (
            "The source contains possible ML-KEM or FIPS 203 context; "
            "incomplete requirement metadata requires manual review."
        )

    parent_by_node = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            parent_by_node[child] = parent

    insecure_calls = [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and node.lineno == line
        and resolve_imported_name(node.func, bindings) in INSECURE_RANDOM_APIS
    ]
    if len(insecure_calls) != 1:
        return None, (
            "The finding line must contain exactly one insecure-random API "
            "call to avoid ambiguous or overlapping edits."
        )
    call = insecure_calls[0]
    if (
        finding.get("api") != _SUPPORTED_API
        or resolve_imported_name(call.func, bindings) != _SUPPORTED_API
        or not isinstance(call.func, ast.Attribute)
        or not isinstance(call.func.value, ast.Name)
        or call.func.value.id != "random"
        or call.func.attr != "getrandbits"
    ):
        return None, (
            "Only the explicit random.getrandbits API spelling is supported."
        )
    if (
        len(call.args) != 1
        or call.keywords
        or not isinstance(call.args[0], ast.Constant)
        or isinstance(call.args[0].value, bool)
        or not isinstance(call.args[0].value, int)
        or call.args[0].value <= 0
    ):
        return None, (
            "The edit requires one positive integer literal bit count and "
            "does not infer dynamic arguments."
        )

    top_level_statement = _top_level_statement(call, parent_by_node)
    if not isinstance(top_level_statement, ast.Assign):
        return None, (
            "Only a module-scope assignment with a statically resolved "
            "finding is supported."
        )
    if (
        len(top_level_statement.targets) != 1
        or not isinstance(top_level_statement.targets[0], ast.Name)
        or top_level_statement.value is not call
        or sum(statement.lineno == line for statement in tree.body) != 1
    ):
        return None, (
            "The finding must be the sole direct value of one simple "
            "module-scope assignment."
        )

    source_lines = raw_source.splitlines(keepends=True)
    if line > len(source_lines):
        return None, "The finding line is outside the current source snapshot."
    source_line = source_lines[line - 1]
    if source_line.endswith(b"\r\n"):
        line_body = source_line[:-2]
    elif source_line.endswith((b"\n", b"\r")):
        line_body = source_line[:-1]
    else:
        line_body = source_line
    if _line_has_comments_or_strings(source, line):
        return None, (
            "Comments and string literals on the finding line are not copied "
            "into source proposals."
        )

    start = call.func.col_offset
    end = call.func.end_col_offset
    if (
        start < 0
        or end <= start
        or end > len(line_body)
        or line_body[start:end] != b"random.getrandbits"
    ):
        return None, (
            "The exact source API text does not match the parsed finding."
        )
    expected_text = line_body.decode("utf-8", errors="strict")
    if redact_sensitive_text(expected_text) != expected_text:
        return None, (
            "The finding line may contain a secret value and cannot be "
            "included in a source proposal."
        )

    replacement_line = (
        line_body[:start] + b"secrets.randbits" + line_body[end:]
    ).decode("utf-8", errors="strict")
    line_offset = sum(len(item) for item in source_lines[:line - 1])
    updated_source = (
        raw_source[:line_offset + start]
        + b"secrets.randbits"
        + raw_source[line_offset + end:]
    ).decode("utf-8", errors="strict")
    if redact_sensitive_text(replacement_line) != replacement_line:
        return None, "The replacement contains secret-shaped source text."

    try:
        updated_tree = ast.parse(updated_source, filename=file_path)
    except SyntaxError:
        return None, "The proposed source does not parse as Python."

    expected_tree = copy.deepcopy(tree)
    expected_call = next(
        (
            node for node in ast.walk(expected_tree)
            if isinstance(node, ast.Call)
            and node.lineno == line
            and node.col_offset == call.col_offset
        ),
        None,
    )
    if (
        expected_call is None
        or not isinstance(expected_call.func, ast.Attribute)
        or not isinstance(expected_call.func.value, ast.Name)
    ):
        return None, "The source edit could not be validated against its AST."
    expected_call.func.value.id = "secrets"
    expected_call.func.attr = "randbits"
    if ast.dump(expected_tree) != ast.dump(updated_tree):
        return None, (
            "AST validation found changes beyond the intended API name."
        )

    source_hash = hashlib.sha256(raw_source).hexdigest()
    proposal_identity = hashlib.sha256(json.dumps([
        finding.get("rule_id"),
        file_path,
        line,
        source_hash,
        hashlib.sha256((finding.get("evidence") or "").encode("utf-8")).hexdigest(),
        hashlib.sha256(expected_text.encode("utf-8")).hexdigest(),
        hashlib.sha256(replacement_line.encode("utf-8")).hexdigest(),
    ], separators=(",", ":")).encode("utf-8")).hexdigest()[:40]

    return {
        "proposal_id": "cg008-" + proposal_identity,
        "rule_id": "CG008",
        "file_path": file_path,
        "original_sha256": source_hash,
        "line": line,
        "expected_text": expected_text,
        "replacement": replacement_line,
    }, None


def _top_level_statement(node, parent_by_node):
    nested_scopes = (
        ast.AsyncFunctionDef,
        ast.ClassDef,
        ast.FunctionDef,
        ast.Lambda,
        ast.ListComp,
        ast.SetComp,
        ast.DictComp,
        ast.GeneratorExp,
    )
    current = node
    while current in parent_by_node:
        parent = parent_by_node[current]
        if isinstance(parent, nested_scopes):
            return None
        if isinstance(parent, ast.Module):
            return current
        current = parent
    return None


def _has_module_name_shadowing(tree):
    names = {"random", "secrets"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in names:
            if isinstance(node.ctx, (ast.Store, ast.Del)):
                return True
        if isinstance(node, ast.arg) and node.arg in names:
            return True
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.name in names:
                return True
        if (
            isinstance(node, ast.Attribute)
            and node.attr in {"getrandbits", "randbits"}
            and isinstance(node.value, ast.Name)
            and node.value.id in names
            and isinstance(node.ctx, (ast.Store, ast.Del))
        ):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id in {
                "delattr",
                "eval",
                "exec",
                "globals",
                "locals",
                "setattr",
                "vars",
            }:
                return True
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            if names.intersection(node.names):
                return True
    return False


def _line_has_comments_or_strings(source, line):
    try:
        return any(
            token.start[0] == line
            and token.type in {tokenize.COMMENT, tokenize.STRING}
            for token in tokenize.generate_tokens(io.StringIO(source).readline)
        )
    except (IndentationError, tokenize.TokenError):
        return True


def _has_local_stdlib_shadow(root, file_path):
    source_path = root.joinpath(*PurePosixPath(file_path).parts)
    for directory in _workspace_ancestors(source_path.parent, root):
        for module_name in ("random", "secrets"):
            if (
                (directory / f"{module_name}.py").exists()
                or (directory / module_name / "__init__.py").exists()
            ):
                return True
    return False
