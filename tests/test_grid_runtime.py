"""Tests for NodeGrid, ParameterBounds, and GridLedger."""

from __future__ import annotations

import pytest

from replay_diff_kit.grid_runtime import GridValidationError, load_default_grid


def test_default_grid_loads_and_validates() -> None:
    grid = load_default_grid()
    summary = grid.status_summary()
    assert summary["constraints_passed"] is True
    assert summary["axis_count"] > 10
    assert summary["generation"] == 1
    assert "strict_precision" in summary["regimes"]


def test_regime_selection_and_clamping() -> None:
    grid = load_default_grid()
    strict = grid.select_regime("strict_precision")
    assert strict.get_str("hash_algorithm") == "fnv1a_dual64"
    assert strict.get_float("numeric_diff_epsilon") == 0.0

    clamped = grid.clamp_overrides({"chunk_frame_count": 9999999, "numeric_diff_epsilon": -5.0})
    assert clamped["chunk_frame_count"] == 100000
    assert clamped["numeric_diff_epsilon"] == 0.0

    with pytest.raises(GridValidationError):
        grid.select_regime("missing_regime")


def test_boundary_auto_expansion_increments_generation() -> None:
    grid = load_default_grid()
    expanded = grid.expand_boundary_if_saturated("chunk_frame_count", 100000)
    assert expanded.generation == grid.generation + 1
    assert expanded.bounds("chunk_frame_count").axis["high"] == 200000


def test_grid_ledger_enforces_sequential_transitions() -> None:
    grid = load_default_grid()
    ledger = grid.ledger
    with pytest.raises(GridValidationError):
        ledger.transition("cell_stream_chunked", "promoted")

    order = ledger.lifecycle_order
    for next_state in order[1:]:
        current = ledger.get_state("cell_stream_chunked")
        if order.index(next_state) > order.index(current):
            assert ledger.transition("cell_stream_chunked", next_state, cost_ms=1.5) == next_state
    assert ledger.get_state("cell_stream_chunked") == "promoted"
