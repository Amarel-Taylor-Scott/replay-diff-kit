"""Exact binary-search FNV-1a state-hash divergence bisector."""

from __future__ import annotations

import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

from .grid_runtime import NodeGrid, load_default_grid
from .snapshot_diff import diff_snapshots
from .tape import extract_trace_bundle


class BisectError(ValueError):
    """Raised when divergence bisection exceeds grid limits or receives invalid inputs."""


def _check_budget(probe_count: int, probe_limit: int, start_ns: float, timeout_ms: int, ms_per_s: float) -> float:
    elapsed_ms = (time.monotonic() - start_ns) * ms_per_s
    if probe_count > probe_limit:
        raise BisectError(f"Bisect probe count {probe_count} exceeded limit {probe_limit}")
    if elapsed_ms > float(timeout_ms):
        raise BisectError(f"Bisect elapsed {elapsed_ms} ms exceeded timeout {timeout_ms} ms")
    return elapsed_ms


def bisect_with_probes(
    ticks: Sequence[int],
    probe_fn: Callable[[int], bool],
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Find the first divergent tick using binary search over a boolean match predicate."""
    active_grid = grid if grid is not None else load_default_grid()
    sorted_ticks = sorted(int(tick) for tick in ticks)
    max_ticks = active_grid.get_int("bisect_max_ticks")
    if len(sorted_ticks) > max_ticks:
        raise BisectError(f"Tick count {len(sorted_ticks)} exceeds bisect_max_ticks {max_ticks}")
    probe_limit = active_grid.get_int("bisect_max_probes")
    timeout_ms = active_grid.get_int("bisect_timeout_ms")
    midpoint_divisor = active_grid.get_int("midpoint_divisor")
    ms_per_s = active_grid.get_float("ms_per_second")
    round_digits = active_grid.get_int("numeric_round_digits")
    start_time = time.monotonic()

    if not sorted_ticks:
        return {
            "diverged": False,
            "first_divergent_tick": None,
            "preceding_matching_tick": None,
            "total_ticks": 0,
            "probe_count": 0,
            "probe_limit": probe_limit,
            "elapsed_ms": 0.0,
            "reason": "empty_ticks",
            "probe_history": [],
        }

    probe_history: List[Dict[str, Any]] = []
    probe_count = 0

    def _run_probe(idx: int) -> bool:
        nonlocal probe_count
        tick = sorted_ticks[idx]
        probe_count += 1
        _check_budget(probe_count, probe_limit, start_time, timeout_ms, ms_per_s)
        matched = bool(probe_fn(tick))
        probe_history.append({"tick": tick, "index": idx, "matched": matched})
        return matched

    low = 0
    high = len(sorted_ticks) - 1

    if not _run_probe(low):
        elapsed_ms = (time.monotonic() - start_time) * ms_per_s
        return {
            "diverged": True,
            "first_divergent_tick": sorted_ticks[low],
            "preceding_matching_tick": None,
            "total_ticks": len(sorted_ticks),
            "probe_count": probe_count,
            "probe_limit": probe_limit,
            "elapsed_ms": round(elapsed_ms, round_digits),
            "reason": "predicate_mismatch",
            "probe_history": probe_history,
        }

    if low == high:
        elapsed_ms = (time.monotonic() - start_time) * ms_per_s
        return {
            "diverged": False,
            "first_divergent_tick": None,
            "preceding_matching_tick": sorted_ticks[low],
            "total_ticks": len(sorted_ticks),
            "probe_count": probe_count,
            "probe_limit": probe_limit,
            "elapsed_ms": round(elapsed_ms, round_digits),
            "reason": "matched",
            "probe_history": probe_history,
        }

    if _run_probe(high):
        elapsed_ms = (time.monotonic() - start_time) * ms_per_s
        return {
            "diverged": False,
            "first_divergent_tick": None,
            "preceding_matching_tick": sorted_ticks[high],
            "total_ticks": len(sorted_ticks),
            "probe_count": probe_count,
            "probe_limit": probe_limit,
            "elapsed_ms": round(elapsed_ms, round_digits),
            "reason": "matched",
            "probe_history": probe_history,
        }

    while high - low > 1:
        mid = (low + high) // midpoint_divisor
        if _run_probe(mid):
            low = mid
        else:
            high = mid

    elapsed_ms = (time.monotonic() - start_time) * ms_per_s
    return {
        "diverged": True,
        "first_divergent_tick": sorted_ticks[high],
        "preceding_matching_tick": sorted_ticks[low],
        "total_ticks": len(sorted_ticks),
        "probe_count": probe_count,
        "probe_limit": probe_limit,
        "elapsed_ms": round(elapsed_ms, round_digits),
        "reason": "predicate_mismatch",
        "probe_history": probe_history,
    }


def _normalize_snapshot_map(raw: Optional[Mapping[Any, Any]]) -> Dict[int, Any]:
    if raw is None:
        return {}
    result: Dict[int, Any] = {}
    for key, value in raw.items():
        result[int(key)] = value
    return result


def bisect_traces(
    baseline_trace: Any,
    candidate_trace: Any,
    baseline_snapshots: Optional[Mapping[Any, Any]] = None,
    candidate_snapshots: Optional[Mapping[Any, Any]] = None,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Bisect two tick-to-digest traces and diff snapshots at the first divergent tick."""
    active_grid = grid if grid is not None else load_default_grid()
    base_digests, embedded_base_snaps = extract_trace_bundle(baseline_trace)
    cand_digests, embedded_cand_snaps = extract_trace_bundle(candidate_trace)

    base_snaps = embedded_base_snaps
    if baseline_snapshots is not None:
        base_snaps = {**embedded_base_snaps, **_normalize_snapshot_map(baseline_snapshots)}

    cand_snaps = embedded_cand_snaps
    if candidate_snapshots is not None:
        cand_snaps = {**embedded_cand_snaps, **_normalize_snapshot_map(candidate_snapshots)}

    all_ticks = sorted(set(base_digests.keys()) | set(cand_digests.keys()))
    if not all_ticks:
        return {
            "diverged": False,
            "first_divergent_tick": None,
            "preceding_matching_tick": None,
            "total_ticks": 0,
            "probe_count": 0,
            "probe_limit": active_grid.get_int("bisect_max_probes"),
            "elapsed_ms": 0.0,
            "baseline_digest": None,
            "candidate_digest": None,
            "preceding_digest": None,
            "reason": "empty_traces",
            "probe_history": [],
            "snapshot_delta_paths": [],
            "snapshot_diff": None,
        }

    def _matches(tick: int) -> bool:
        if tick not in base_digests or tick not in cand_digests:
            return False
        return base_digests[tick] == cand_digests[tick]

    result = bisect_with_probes(all_ticks, _matches, grid=active_grid)
    reconverged = False
    if not result["diverged"]:
        for idx, tick in enumerate(all_ticks):
            if not _matches(tick):
                result["diverged"] = True
                result["first_divergent_tick"] = tick
                result["preceding_matching_tick"] = None if idx == 0 else all_ticks[idx - 1]
                reconverged = True
                break
    first_div = result["first_divergent_tick"]
    prev_match = result["preceding_matching_tick"]

    detailed_history: List[Dict[str, Any]] = []
    for step in result["probe_history"]:
        tick = step["tick"]
        detailed_history.append(
            {
                "tick": tick,
                "index": step["index"],
                "matched": step["matched"],
                "baseline_digest": base_digests.get(tick),
                "candidate_digest": cand_digests.get(tick),
            }
        )
    result["probe_history"] = detailed_history

    if first_div is None:
        result["reason"] = "traces_match"
        result["baseline_digest"] = None
        result["candidate_digest"] = None
        result["preceding_digest"] = base_digests.get(prev_match) if prev_match is not None else None
        result["snapshot_delta_paths"] = []
        result["snapshot_diff"] = None
        return result

    base_d = base_digests.get(first_div)
    cand_d = cand_digests.get(first_div)
    result["baseline_digest"] = base_d
    result["candidate_digest"] = cand_d
    result["preceding_digest"] = base_digests.get(prev_match) if prev_match is not None else None
    if base_d is None or cand_d is None:
        result["reason"] = "missing_tick_digest"
    elif reconverged:
        result["reason"] = "digest_mismatch_reconverged"
    else:
        result["reason"] = "digest_mismatch"

    if first_div in base_snaps and first_div in cand_snaps:
        snap_report = diff_snapshots(base_snaps[first_div], cand_snaps[first_div], grid=active_grid)
        result["snapshot_diff"] = snap_report
        result["snapshot_delta_paths"] = list(snap_report["paths"])
    else:
        result["snapshot_diff"] = None
        result["snapshot_delta_paths"] = []

    return result
