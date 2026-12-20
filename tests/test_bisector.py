"""Tests for binary-search FNV-1a divergence bisector."""

from __future__ import annotations

import math

import pytest

from replay_diff_kit.bisector import BisectError, bisect_traces, bisect_with_probes
from replay_diff_kit.grid_runtime import load_default_grid
from replay_diff_kit.tape import fnv1a_32_hex


def _make_divergent_pair(total: int, diverge_at: int) -> tuple[dict[str, str], dict[str, str]]:
    base = {}
    cand = {}
    for tick in range(total):
        h_base = fnv1a_32_hex(f"base:{tick}")
        base[str(tick)] = h_base
        cand[str(tick)] = h_base if tick < diverge_at else fnv1a_32_hex(f"cand:{tick}")
    return base, cand


@pytest.mark.parametrize("total,diverge_at", [(1, 0), (8, 0), (8, 1), (8, 7), (1024, 379), (1024, 1023)])
def test_bisect_finds_exact_first_divergent_tick(total: int, diverge_at: int) -> None:
    base, cand = _make_divergent_pair(total, diverge_at)
    report = bisect_traces(base, cand)
    assert report["diverged"] is True
    assert report["first_divergent_tick"] == diverge_at
    assert report["preceding_matching_tick"] == (None if diverge_at == 0 else diverge_at - 1)
    max_expected_probes = math.ceil(math.log2(max(2, total))) + 2
    assert report["probe_count"] <= max_expected_probes


def test_bisect_identical_and_empty_traces() -> None:
    base, _ = _make_divergent_pair(64, 999)
    same_report = bisect_traces(base, base)
    assert same_report["diverged"] is False
    assert same_report["first_divergent_tick"] is None
    assert same_report["preceding_matching_tick"] == 63

    empty_report = bisect_traces({}, {})
    assert empty_report["diverged"] is False
    assert empty_report["reason"] == "empty_traces"


def test_bisect_reports_snapshot_delta_paths_and_handles_missing_tick() -> None:
    base_frames = [
        {"frame": 0, "stateHash": "h0", "state": {"pos": {"x": 0.0, "y": 0.0}}},
        {"frame": 5, "stateHash": "h5", "state": {"pos": {"x": 1.0, "y": 2.0}}},
        {"frame": 10, "stateHash": "h10_a", "state": {"pos": {"x": 3.0, "y": 4.0}, "vel": 1.0}},
    ]
    cand_frames = [
        {"frame": 0, "stateHash": "h0", "state": {"pos": {"x": 0.0, "y": 0.0}}},
        {"frame": 5, "stateHash": "h5", "state": {"pos": {"x": 1.0, "y": 2.0}}},
        {"frame": 10, "stateHash": "h10_b", "state": {"pos": {"x": 3.5, "y": 4.0}, "vel": 2.0}},
    ]
    report = bisect_traces(base_frames, cand_frames)
    assert report["first_divergent_tick"] == 10
    assert report["preceding_matching_tick"] == 5
    assert report["snapshot_delta_paths"] == ["pos.x", "vel"]
    assert report["snapshot_diff"]["deltas"][0]["numeric_delta"] == 0.5

    missing_report = bisect_traces({"0": "a", "1": "b"}, {"0": "a"})
    assert missing_report["diverged"] is True
    assert missing_report["first_divergent_tick"] == 1
    assert missing_report["reason"] == "missing_tick_digest"


def test_bisect_with_probes_and_limit_enforcement() -> None:
    called: list[int] = []

    def pred(tick: int) -> bool:
        called.append(tick)
        return tick < 42

    report = bisect_with_probes(range(100), pred)
    assert report["first_divergent_tick"] == 42
    assert report["preceding_matching_tick"] == 41
    assert len(called) == report["probe_count"]

    tight_grid = load_default_grid().with_overrides({"bisect_max_probes": 2})
    with pytest.raises(BisectError, match="exceeded limit"):
        bisect_with_probes(range(100), lambda t: t < 50, grid=tight_grid)


def test_bisect_catches_reconverged_mid_trace_divergence() -> None:
    base = {str(t): f"h{t}" for t in range(10)}
    cand = dict(base)
    cand["4"] = "diverged_4"
    report = bisect_traces(base, cand)
    assert report["diverged"] is True
    assert report["first_divergent_tick"] == 4
    assert report["preceding_matching_tick"] == 3
    assert report["reason"] == "digest_mismatch_reconverged"
