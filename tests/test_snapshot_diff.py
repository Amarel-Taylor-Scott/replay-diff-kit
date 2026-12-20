"""Tests for deterministic JSON snapshot diff viewer."""

from __future__ import annotations

import pytest

from replay_diff_kit.grid_runtime import load_default_grid
from replay_diff_kit.snapshot_diff import SnapshotDiffError, diff_snapshots, format_diff_report


def test_identical_snapshots_equal() -> None:
    snap = {"tick": 5, "actor": {"x": 1.0, "y": 2.0}, "flags": [True, False]}
    report = diff_snapshots(snap, {"flags": [True, False], "actor": {"y": 2.0, "x": 1.0}, "tick": 5})
    assert report["equal"] is True
    assert report["delta_count"] == 0
    assert format_diff_report(report) == "snapshots equal (0 deltas)"


def test_added_removed_changed_and_numeric_delta() -> None:
    left = {"a": 10.0, "b": "keep", "gone": 3, "items": [1, 2], "flag": True}
    right = {"a": 12.5, "b": "keep", "added": 7, "items": [1, 5, 9], "flag": 1}
    report = diff_snapshots(left, right)
    assert report["equal"] is False
    assert report["added_count"] == 2
    assert report["removed_count"] == 1
    assert report["changed_count"] == 3
    by_path = {entry["path"]: entry for entry in report["deltas"]}
    assert by_path["a"]["numeric_delta"] == 2.5
    assert by_path["items[1]"]["numeric_delta"] == 3.0
    assert by_path["items[2]"]["kind"] == "added"
    assert by_path["gone"]["kind"] == "removed"
    assert by_path["flag"]["kind"] == "changed"
    text = format_diff_report(report)
    assert "delta=2.5" in text


def test_epsilon_suppression_and_strict_override() -> None:
    left = {"x": 1.0000001}
    right = {"x": 1.0000002}
    assert diff_snapshots(left, right, epsilon=1e-6)["equal"] is True
    strict = diff_snapshots(left, right, epsilon=0.0)
    assert strict["equal"] is False
    assert strict["changed_count"] == 1


def test_truncation_and_depth_guard() -> None:
    grid = load_default_grid().with_overrides({"max_diff_paths": 2, "max_snapshot_depth": 3})
    report = diff_snapshots({"a": 1, "b": 2, "c": 3}, {"a": 9, "b": 8, "c": 7}, grid=grid)
    assert report["truncated"] is True
    assert report["delta_count"] == 2

    nested = {"a": {"b": {"c": {"d": {"e": 1}}}}}
    with pytest.raises(SnapshotDiffError, match="max_snapshot_depth"):
        diff_snapshots(nested, nested, grid=grid)
