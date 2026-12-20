"""Deterministic JSON snapshot delta viewer with numeric delta reporting."""

from __future__ import annotations

import math
from typing import Any, Dict, List, Optional

from .grid_runtime import NodeGrid, load_default_grid


class SnapshotDiffError(ValueError):
    """Raised when snapshot structures exceed configured traversal bounds."""


def _is_real_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float))


def _join_path(prefix: str, key: str) -> str:
    if not prefix:
        return key
    return f"{prefix}.{key}"


def _join_index(prefix: str, index: int) -> str:
    base = prefix if prefix else "$"
    return f"{base}[{index}]"


def _round_numeric(value: float, digits: int) -> float:
    return round(float(value), digits)


def diff_snapshots(
    left: Any,
    right: Any,
    grid: Optional[NodeGrid] = None,
    epsilon: Optional[float] = None,
) -> Dict[str, Any]:
    """Compare two JSON-compatible snapshots and report deterministic leaf deltas."""
    active_grid = grid if grid is not None else load_default_grid()
    max_depth = active_grid.get_int("max_snapshot_depth")
    max_entries = active_grid.get_int("max_snapshot_entries")
    max_paths = active_grid.get_int("max_diff_paths")
    round_digits = active_grid.get_int("numeric_round_digits")
    tolerance = active_grid.get_float("numeric_diff_epsilon") if epsilon is None else float(epsilon)
    if tolerance < 0.0:
        raise SnapshotDiffError("Numeric diff epsilon cannot be negative")

    deltas: List[Dict[str, Any]] = []
    visited = 0
    truncated = False

    def _record(entry: Dict[str, Any]) -> None:
        nonlocal truncated
        if len(deltas) >= max_paths:
            truncated = True
            return
        deltas.append(entry)

    def _walk(lhs: Any, rhs: Any, path: str, depth: int) -> None:
        nonlocal visited, truncated
        if truncated:
            return
        if depth > max_depth:
            raise SnapshotDiffError(f"Snapshot depth exceeds max_snapshot_depth ({max_depth}) at {path}")
        visited += 1
        if visited > max_entries:
            raise SnapshotDiffError(
                f"Snapshot entries exceed max_snapshot_entries ({max_entries}) at {path}"
            )

        if isinstance(lhs, dict) and isinstance(rhs, dict):
            all_keys = sorted(set(lhs.keys()) | set(rhs.keys()))
            for key in all_keys:
                child_path = _join_path(path, str(key))
                in_left = key in lhs
                in_right = key in rhs
                if in_left and not in_right:
                    _record({"path": child_path, "kind": "removed", "before": lhs[key]})
                elif in_right and not in_left:
                    _record({"path": child_path, "kind": "added", "after": rhs[key]})
                else:
                    _walk(lhs[key], rhs[key], child_path, depth + 1)
                if truncated:
                    return
            return

        if isinstance(lhs, list) and isinstance(rhs, list):
            left_len = len(lhs)
            right_len = len(rhs)
            common_len = min(left_len, right_len)
            idx = 0
            while idx < common_len:
                _walk(lhs[idx], rhs[idx], _join_index(path, idx), depth + 1)
                if truncated:
                    return
                idx += 1
            while idx < left_len:
                _record({"path": _join_index(path, idx), "kind": "removed", "before": lhs[idx]})
                if truncated:
                    return
                idx += 1
            while idx < right_len:
                _record({"path": _join_index(path, idx), "kind": "added", "after": rhs[idx]})
                if truncated:
                    return
                idx += 1
            return

        if _is_real_number(lhs) and _is_real_number(rhs):
            lhs_f = float(lhs)
            rhs_f = float(rhs)
            if math.isnan(lhs_f) or math.isnan(rhs_f):
                if not (math.isnan(lhs_f) and math.isnan(rhs_f)):
                    _record(
                        {
                            "path": path if path else "$",
                            "kind": "changed",
                            "before": lhs,
                            "after": rhs,
                        }
                    )
                return
            delta = rhs_f - lhs_f
            if abs(delta) <= tolerance:
                return
            _record(
                {
                    "path": path if path else "$",
                    "kind": "changed",
                    "before": lhs,
                    "after": rhs,
                    "numeric_delta": _round_numeric(delta, round_digits),
                }
            )
            return

        if type(lhs) is not type(rhs) or lhs != rhs:
            _record(
                {
                    "path": path if path else "$",
                    "kind": "changed",
                    "before": lhs,
                    "after": rhs,
                }
            )

    _walk(left, right, "", 0)

    added_count = 0
    removed_count = 0
    changed_count = 0
    paths: List[str] = []
    for item in deltas:
        paths.append(item["path"])
        kind = item["kind"]
        if kind == "added":
            added_count += 1
        elif kind == "removed":
            removed_count += 1
        else:
            changed_count += 1

    return {
        "equal": len(deltas) == 0 and not truncated,
        "delta_count": len(deltas),
        "added_count": added_count,
        "removed_count": removed_count,
        "changed_count": changed_count,
        "truncated": truncated,
        "epsilon": tolerance,
        "paths": paths,
        "deltas": deltas,
    }


def format_diff_report(report: Dict[str, Any]) -> str:
    """Render a concise deterministic text summary of a snapshot diff report."""
    if report.get("equal"):
        return "snapshots equal (0 deltas)"
    lines: List[str] = [f"deltas={report['delta_count']}"]
    for item in report.get("deltas", []):
        kind = item["kind"]
        path = item["path"]
        if kind == "added":
            lines.append(f"+ {path}: {item['after']!r}")
        elif kind == "removed":
            lines.append(f"- {path}: {item['before']!r}")
        elif "numeric_delta" in item:
            lines.append(
                f"~ {path}: {item['before']!r} -> {item['after']!r} (delta={item['numeric_delta']})"
            )
        else:
            lines.append(f"~ {path}: {item['before']!r} -> {item['after']!r}")
    return "\n".join(lines)
