"""Standalone pure-stdlib RFC 8785 JCS canonicalizer and volatile-path exclusion helper."""

from __future__ import annotations

import copy
import hashlib
import math
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .grid_runtime import NodeGrid, load_default_grid
from .snapshot_diff import diff_snapshots


class JcsCanonicalizationError(ValueError):
    """Raised when a value cannot be serialized under RFC 8785 JCS."""


def _resolve_grid(grid: Optional[NodeGrid]) -> NodeGrid:
    return grid if grid is not None else load_default_grid()


def format_jcs_number(
    value: int | float,
    *,
    grid: Optional[NodeGrid] = None,
) -> str:
    """Serialize a finite JSON number using RFC 8785 / ECMAScript Number::toString(10)."""
    active_grid = _resolve_grid(grid)
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise JcsCanonicalizationError(f"Expected int or float, got {type(value).__name__}")
    if isinstance(value, int):
        if value == 0:
            return "0"
        try:
            as_float = float(value)
        except OverflowError as exc:
            raise JcsCanonicalizationError("Integer overflows IEEE-754 binary64") from exc
        if not math.isfinite(as_float) or int(as_float) != value:
            raise JcsCanonicalizationError(
                f"Integer {value} is not exactly representable as IEEE-754 binary64"
            )
        num = as_float
    else:
        if not math.isfinite(value):
            raise JcsCanonicalizationError(f"Non-finite number not allowed: {value!r}")
        if value == 0.0:
            return "0"
        num = value

    sign = "-" if num < 0.0 else ""
    raw = repr(abs(num)).lower()
    if "e" in raw:
        mantissa, exp_str = raw.split("e", 1)
        exp_val = int(exp_str)
    else:
        mantissa = raw
        exp_val = 0

    if "." in mantissa:
        dot_idx = mantissa.index(".")
        frac_digits = len(mantissa) - dot_idx - 1
        digits_raw = mantissa[:dot_idx] + mantissa[dot_idx + 1 :]
    else:
        frac_digits = 0
        digits_raw = mantissa

    digits_no_lead = digits_raw.lstrip("0")
    digits = digits_no_lead.rstrip("0")
    trailing_zeros = len(digits_no_lead) - len(digits)
    sig_count = len(digits)
    decimal_exp = exp_val - frac_digits + trailing_zeros + sig_count

    max_fixed_exp = active_grid.get_int("jcs_min_scientific_exp_inclusive")
    min_fixed_exp = active_grid.get_int("jcs_max_small_scientific_exp_exclusive")

    if sig_count <= decimal_exp <= max_fixed_exp:
        return sign + digits + ("0" * (decimal_exp - sig_count))
    if 0 < decimal_exp <= max_fixed_exp:
        return sign + digits[:decimal_exp] + "." + digits[decimal_exp:]
    if min_fixed_exp < decimal_exp <= 0:
        return sign + "0." + ("0" * (-decimal_exp)) + digits

    sci_exp = decimal_exp - 1
    exp_sign = "+" if sci_exp >= 0 else "-"
    exp_digits = str(abs(sci_exp))
    if sig_count == 1:
        body = digits
    else:
        body = digits[0] + "." + digits[1:]
    return f"{sign}{body}e{exp_sign}{exp_digits}"


def format_jcs_string(
    value: str,
    *,
    grid: Optional[NodeGrid] = None,
) -> str:
    """Serialize a JSON string per RFC 8785 Section 3.2.2.2."""
    active_grid = _resolve_grid(grid)
    if not isinstance(value, str):
        raise JcsCanonicalizationError(f"Expected str, got {type(value).__name__}")
    escape_map = active_grid.get("jcs_char_escape_map")
    ctrl_limit = active_grid.get_int("jcs_control_char_limit")
    escape_width = active_grid.get_int("jcs_unicode_escape_width")
    surrogate_low = active_grid.get_int("jcs_surrogate_low")
    surrogate_high = active_grid.get_int("jcs_surrogate_high")

    out = ['"']
    for ch in value:
        code = ord(ch)
        if surrogate_low <= code <= surrogate_high:
            raise JcsCanonicalizationError(
                f"Unpaired surrogate code unit U+{code:0{escape_width}X} not allowed"
            )
        mapped = escape_map.get(ch)
        if mapped is not None:
            out.append(mapped)
        elif code < ctrl_limit:
            out.append(f"\\u{code:0{escape_width}x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def utf16_code_unit_sort_key(key: str) -> bytes:
    """Return a byte key ordered identically to UTF-16 code-unit lexicographic order."""
    return key.encode("utf-16-be", errors="surrogatepass")


def _parse_volatile_path(path: str, grid: NodeGrid) -> Tuple[str, ...]:
    prefix = grid.get_str("volatile_path_prefix")
    list_wild = grid.get_str("volatile_list_wildcard_token")
    wild = grid.get_str("volatile_wildcard_segment")
    normalized = path.strip()
    if normalized.startswith(prefix):
        normalized = normalized[len(prefix) :]
    elif normalized.startswith("$"):
        normalized = normalized[1:].lstrip(".")
    if not normalized:
        return ()
    tokens: List[str] = []
    for raw_part in normalized.split("."):
        part = raw_part.strip()
        if not part:
            continue
        if part.endswith(list_wild):
            head = part[: -len(list_wild)]
            if head:
                tokens.append(head)
            tokens.append(wild)
        else:
            tokens.append(part)
    return tuple(tokens)


def _delete_at_segments(node: Any, segments: Tuple[str, ...], wild: str) -> Any:
    if not segments:
        return node
    head = segments[0]
    tail = segments[1:]
    if isinstance(node, dict):
        if not tail:
            if head == wild:
                return {}
            node.pop(head, None)
            return node
        if head == wild:
            for key in list(node.keys()):
                node[key] = _delete_at_segments(node[key], tail, wild)
        elif head in node:
            node[head] = _delete_at_segments(node[head], tail, wild)
        return node
    if isinstance(node, list):
        if head == wild:
            if not tail:
                return []
            return [_delete_at_segments(item, tail, wild) for item in node]
        if head.isdigit():
            idx = int(head)
            if 0 <= idx < len(node):
                if not tail:
                    del node[idx]
                else:
                    node[idx] = _delete_at_segments(node[idx], tail, wild)
        return node
    return node


def strip_volatile_paths(
    value: Any,
    volatile_paths: Optional[Sequence[str]] = None,
    *,
    grid: Optional[NodeGrid] = None,
) -> Any:
    """Return a deep copy with configured volatile JSON paths removed deterministically."""
    active_grid = _resolve_grid(grid)
    paths = (
        [str(p) for p in active_grid.get_list("default_volatile_paths")]
        if volatile_paths is None
        else [str(p) for p in volatile_paths]
    )
    wild = active_grid.get_str("volatile_wildcard_segment")
    cloned = copy.deepcopy(value)
    for path in paths:
        segments = _parse_volatile_path(path, active_grid)
        if segments:
            cloned = _delete_at_segments(cloned, segments, wild)
    return cloned


def _encode_jcs(
    value: Any,
    grid: NodeGrid,
    depth: int,
    max_depth: int,
    item_sep: str,
    kv_sep: str,
) -> str:
    if depth > max_depth:
        raise JcsCanonicalizationError(
            f"Value nesting depth exceeds configured jcs_max_nesting_depth={max_depth}"
        )
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return format_jcs_number(value, grid=grid)
    if isinstance(value, str):
        return format_jcs_string(value, grid=grid)
    if isinstance(value, (list, tuple)):
        next_depth = depth + 1
        encoded = [
            _encode_jcs(item, grid, next_depth, max_depth, item_sep, kv_sep)
            for item in value
        ]
        return "[" + item_sep.join(encoded) + "]"
    if isinstance(value, Mapping):
        next_depth = depth + 1
        keys = list(value.keys())
        for key in keys:
            if not isinstance(key, str):
                raise JcsCanonicalizationError(
                    f"Object keys must be strings, got {type(key).__name__}"
                )
        keys.sort(key=utf16_code_unit_sort_key)
        members = [
            format_jcs_string(key, grid=grid)
            + kv_sep
            + _encode_jcs(value[key], grid, next_depth, max_depth, item_sep, kv_sep)
            for key in keys
        ]
        return "{" + item_sep.join(members) + "}"
    raise JcsCanonicalizationError(f"Unsupported JSON value type: {type(value).__name__}")


def canonicalize_jcs(
    value: Any,
    *,
    volatile_paths: Optional[Sequence[str]] = None,
    grid: Optional[NodeGrid] = None,
) -> str:
    """Canonicalize value to an exact RFC 8785 JCS string, optionally stripping volatile paths."""
    active_grid = _resolve_grid(grid)
    target = (
        strip_volatile_paths(value, volatile_paths, grid=active_grid)
        if volatile_paths is not None
        else value
    )
    seps = active_grid.get_list("jcs_separators")
    item_sep = str(seps[0])
    kv_sep = str(seps[1])
    max_depth = active_grid.get_int("jcs_max_nesting_depth")
    return _encode_jcs(target, active_grid, 0, max_depth, item_sep, kv_sep)


def canonicalize_jcs_bytes(
    value: Any,
    *,
    volatile_paths: Optional[Sequence[str]] = None,
    grid: Optional[NodeGrid] = None,
) -> bytes:
    """Canonicalize value to UTF-8 RFC 8785 JCS bytes."""
    return canonicalize_jcs(value, volatile_paths=volatile_paths, grid=grid).encode("utf-8")


def compute_jcs_digest(
    value: Any,
    *,
    volatile_paths: Optional[Sequence[str]] = None,
    grid: Optional[NodeGrid] = None,
) -> str:
    """Compute SHA-256 hex digest over UTF-8 RFC 8785 JCS canonical bytes."""
    return hashlib.sha256(
        canonicalize_jcs_bytes(value, volatile_paths=volatile_paths, grid=grid)
    ).hexdigest()


def diff_after_volatile_strip(
    left: Any,
    right: Any,
    *,
    volatile_paths: Optional[Sequence[str]] = None,
    grid: Optional[NodeGrid] = None,
    epsilon: Optional[float] = None,
) -> Dict[str, Any]:
    """Strip volatile paths from both snapshots before running deterministic leaf diffing."""
    active_grid = _resolve_grid(grid)
    clean_left = strip_volatile_paths(left, volatile_paths, grid=active_grid)
    clean_right = strip_volatile_paths(right, volatile_paths, grid=active_grid)
    diff_report = diff_snapshots(clean_left, clean_right, grid=active_grid, epsilon=epsilon)
    left_sha = compute_jcs_digest(clean_left, grid=active_grid)
    right_sha = compute_jcs_digest(clean_right, grid=active_grid)
    return {
        "equal": diff_report["equal"] and left_sha == right_sha,
        "left_jcs_sha256": left_sha,
        "right_jcs_sha256": right_sha,
        "diff": diff_report,
    }
