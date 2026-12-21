"""Reversible RFC 8785 JCS-preconditioned JSON Delta patch compiler, applier, and inverter."""

from __future__ import annotations

import copy
import hmac
from typing import Any, Dict, List, Mapping, Optional, Sequence

from .grid_runtime import NodeGrid, load_default_grid
from .jcs_canonical import compute_jcs_digest


class DeltaPatchError(ValueError):
    """Raised when a reversible JSON delta patch fails structural or JCS digest verification."""


def _exact_json_equal(left: Any, right: Any) -> bool:
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(_exact_json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list):
        if len(left) != len(right):
            return False
        return all(_exact_json_equal(a, b) for a, b in zip(left, right))
    return left == right


def _core_delta_envelope(
    schema_id: str,
    before_digest: str,
    after_digest: str,
    operations: Sequence[Mapping[str, Any]],
) -> Dict[str, Any]:
    return {
        "schema_id": schema_id,
        "before_jcs_sha256": before_digest,
        "after_jcs_sha256": after_digest,
        "op_count": len(operations),
        "operations": [copy.deepcopy(dict(op)) for op in operations],
    }


def _collect_delta_ops(
    before: Any,
    after: Any,
    path: List[str],
    ops: List[Dict[str, Any]],
    depth: int,
    max_depth: int,
    max_ops: int,
) -> None:
    if depth > max_depth:
        raise DeltaPatchError(f"Snapshot depth {depth} exceeds max_snapshot_depth {max_depth}")
    if _exact_json_equal(before, after):
        return

    if isinstance(before, dict) and isinstance(after, dict) and depth < max_depth:
        all_keys = sorted(set(before.keys()) | set(after.keys()))
        for key in all_keys:
            if not isinstance(key, str):
                raise DeltaPatchError("JSON object keys must be strings")
            in_before = key in before
            in_after = key in after
            next_path = path + [key]
            if in_before and not in_after:
                if len(ops) >= max_ops:
                    raise DeltaPatchError(f"Delta operations exceed max_delta_operations {max_ops}")
                ops.append(
                    {
                        "op": "remove_key",
                        "path": next_path,
                        "before": copy.deepcopy(before[key]),
                    }
                )
            elif not in_before and in_after:
                if len(ops) >= max_ops:
                    raise DeltaPatchError(f"Delta operations exceed max_delta_operations {max_ops}")
                ops.append(
                    {
                        "op": "add_key",
                        "path": next_path,
                        "after": copy.deepcopy(after[key]),
                    }
                )
            else:
                _collect_delta_ops(
                    before[key],
                    after[key],
                    next_path,
                    ops,
                    depth + 1,
                    max_depth,
                    max_ops,
                )
        return

    if len(ops) >= max_ops:
        raise DeltaPatchError(f"Delta operations exceed max_delta_operations {max_ops}")
    if not path:
        ops.append(
            {
                "op": "replace_root",
                "path": [],
                "before": copy.deepcopy(before),
                "after": copy.deepcopy(after),
            }
        )
    else:
        ops.append(
            {
                "op": "set_key",
                "path": list(path),
                "before": copy.deepcopy(before),
                "after": copy.deepcopy(after),
            }
        )


def build_reversible_delta(
    before: Any,
    after: Any,
    *,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Compile a deterministic reversible JSON delta patch sealed with RFC 8785 JCS SHA-256 digests."""
    active_grid = grid if grid is not None else load_default_grid()
    max_depth = active_grid.get_int("max_snapshot_depth")
    max_ops = active_grid.get_int("max_delta_operations")
    schema_id = active_grid.get_str("delta_schema_id")

    before_digest = compute_jcs_digest(before, grid=active_grid)
    after_digest = compute_jcs_digest(after, grid=active_grid)
    ops: List[Dict[str, Any]] = []
    _collect_delta_ops(before, after, [], ops, 0, max_depth, max_ops)

    envelope = _core_delta_envelope(schema_id, before_digest, after_digest, ops)
    envelope["delta_jcs_sha256"] = compute_jcs_digest(envelope, grid=active_grid)
    return envelope


def _validate_delta_envelope(patch: Any, active_grid: NodeGrid) -> Dict[str, Any]:
    if not isinstance(patch, Mapping):
        raise DeltaPatchError("Delta patch must be a JSON object")
    required = (
        "schema_id",
        "before_jcs_sha256",
        "after_jcs_sha256",
        "op_count",
        "operations",
        "delta_jcs_sha256",
    )
    for key in required:
        if key not in patch:
            raise DeltaPatchError(f"Missing required delta patch field: {key}")

    expected_schema = active_grid.get_str("delta_schema_id")
    if str(patch["schema_id"]) != expected_schema:
        raise DeltaPatchError(f"Unsupported delta schema_id: {patch['schema_id']}")

    operations = patch["operations"]
    if not isinstance(operations, list):
        raise DeltaPatchError("Delta operations must be a list")
    max_ops = active_grid.get_int("max_delta_operations")
    if len(operations) > max_ops:
        raise DeltaPatchError(f"Delta operation count {len(operations)} exceeds max_delta_operations {max_ops}")
    if isinstance(patch["op_count"], bool) or not isinstance(patch["op_count"], int) or patch["op_count"] != len(operations):
        raise DeltaPatchError("Delta op_count does not match operations length")

    core = _core_delta_envelope(
        str(patch["schema_id"]),
        str(patch["before_jcs_sha256"]),
        str(patch["after_jcs_sha256"]),
        operations,
    )
    expected_digest = compute_jcs_digest(core, grid=active_grid)
    provided_digest = str(patch["delta_jcs_sha256"])
    if not hmac.compare_digest(expected_digest, provided_digest):
        raise DeltaPatchError("Delta patch integrity digest mismatch")
    return core


def _resolve_parent_dict(root: Any, path: Sequence[str]) -> Dict[str, Any]:
    if not path:
        raise DeltaPatchError("Key operation requires a non-empty path")
    cursor = root
    for segment in path[:-1]:
        if not isinstance(cursor, dict) or segment not in cursor:
            raise DeltaPatchError(f"Missing parent object segment: {segment}")
        cursor = cursor[segment]
    if not isinstance(cursor, dict):
        raise DeltaPatchError("Target parent is not a JSON object")
    return cursor


def invert_delta_patch(
    patch: Mapping[str, Any],
    *,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Return the exact algebraic inverse of a verified reversible delta patch."""
    active_grid = grid if grid is not None else load_default_grid()
    core = _validate_delta_envelope(patch, active_grid)
    inverted_ops: List[Dict[str, Any]] = []

    for op in reversed(core["operations"]):
        kind = op.get("op")
        path = list(op.get("path", []))
        if kind == "add_key":
            inverted_ops.append(
                {
                    "op": "remove_key",
                    "path": path,
                    "before": copy.deepcopy(op["after"]),
                }
            )
        elif kind == "remove_key":
            inverted_ops.append(
                {
                    "op": "add_key",
                    "path": path,
                    "after": copy.deepcopy(op["before"]),
                }
            )
        elif kind == "set_key":
            inverted_ops.append(
                {
                    "op": "set_key",
                    "path": path,
                    "before": copy.deepcopy(op["after"]),
                    "after": copy.deepcopy(op["before"]),
                }
            )
        elif kind == "replace_root":
            inverted_ops.append(
                {
                    "op": "replace_root",
                    "path": [],
                    "before": copy.deepcopy(op["after"]),
                    "after": copy.deepcopy(op["before"]),
                }
            )
        else:
            raise DeltaPatchError(f"Unsupported delta operation kind: {kind}")

    inv_core = _core_delta_envelope(
        core["schema_id"],
        core["after_jcs_sha256"],
        core["before_jcs_sha256"],
        inverted_ops,
    )
    inv_core["delta_jcs_sha256"] = compute_jcs_digest(inv_core, grid=active_grid)
    return inv_core


def apply_delta_patch(
    document: Any,
    patch: Mapping[str, Any],
    *,
    verify_digests: bool = True,
    invert: bool = False,
    grid: Optional[NodeGrid] = None,
) -> Any:
    """Apply (or invert-and-apply) a reversible delta patch fail-closed without mutating input."""
    active_grid = grid if grid is not None else load_default_grid()
    effective_patch = invert_delta_patch(patch, grid=active_grid) if invert else patch
    core = _validate_delta_envelope(effective_patch, active_grid)

    if verify_digests:
        actual_before = compute_jcs_digest(document, grid=active_grid)
        if not hmac.compare_digest(actual_before, core["before_jcs_sha256"]):
            raise DeltaPatchError(
                f"Pre-apply JCS SHA-256 mismatch: expected {core['before_jcs_sha256']}, got {actual_before}"
            )

    working = copy.deepcopy(document)
    for op in core["operations"]:
        kind = op.get("op")
        path = op.get("path")
        if not isinstance(path, list) or any(not isinstance(seg, str) for seg in path):
            raise DeltaPatchError("Operation path must be a list of strings")

        if kind == "replace_root":
            if path:
                raise DeltaPatchError("replace_root requires empty path")
            if not _exact_json_equal(working, op.get("before")):
                raise DeltaPatchError("replace_root before value precondition failed")
            working = copy.deepcopy(op.get("after"))
        elif kind == "add_key":
            parent = _resolve_parent_dict(working, path)
            leaf = path[-1]
            if leaf in parent:
                raise DeltaPatchError(f"add_key target already exists: {leaf}")
            parent[leaf] = copy.deepcopy(op.get("after"))
        elif kind == "remove_key":
            parent = _resolve_parent_dict(working, path)
            leaf = path[-1]
            if leaf not in parent:
                raise DeltaPatchError(f"remove_key target missing: {leaf}")
            if not _exact_json_equal(parent[leaf], op.get("before")):
                raise DeltaPatchError(f"remove_key value precondition failed at: {leaf}")
            del parent[leaf]
        elif kind == "set_key":
            parent = _resolve_parent_dict(working, path)
            leaf = path[-1]
            if leaf not in parent:
                raise DeltaPatchError(f"set_key target missing: {leaf}")
            if not _exact_json_equal(parent[leaf], op.get("before")):
                raise DeltaPatchError(f"set_key value precondition failed at: {leaf}")
            parent[leaf] = copy.deepcopy(op.get("after"))
        else:
            raise DeltaPatchError(f"Unsupported delta operation kind: {kind}")

    if verify_digests:
        actual_after = compute_jcs_digest(working, grid=active_grid)
        if not hmac.compare_digest(actual_after, core["after_jcs_sha256"]):
            raise DeltaPatchError(
                f"Post-apply JCS SHA-256 mismatch: expected {core['after_jcs_sha256']}, got {actual_after}"
            )

    return working
