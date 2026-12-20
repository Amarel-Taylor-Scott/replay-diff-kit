"""Declarative NodeGrid, ParameterBounds, and GridLedger runtime."""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional


class GridValidationError(ValueError):
    """Raised when a configuration grid or cell transition violates bounds."""


class ParameterBounds:
    """Validation and runtime clamping helper for a single grid axis."""

    def __init__(self, key: str, axis: Mapping[str, Any]) -> None:
        self.key = key
        self.kind = str(axis.get("type", ""))
        self.axis = copy.deepcopy(dict(axis))

    def validate_value(self, value: Any) -> None:
        if self.kind == "integer_range":
            if isinstance(value, bool) or not isinstance(value, int):
                raise GridValidationError(f"Expected integer for axis {self.key}")
            low = int(self.axis["low"])
            high = int(self.axis["high"])
            if value < low or value > high:
                raise GridValidationError(
                    f"Value {value} out of bounds [{low}, {high}] for {self.key}"
                )
            return
        if self.kind == "float_range":
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise GridValidationError(f"Expected float for axis {self.key}")
            fval = float(value)
            low = float(self.axis["low"])
            high = float(self.axis["high"])
            if fval < low or fval > high:
                raise GridValidationError(
                    f"Value {fval} out of bounds [{low}, {high}] for {self.key}"
                )
            return
        if self.kind == "choice":
            values = self.axis.get("values", [])
            if value not in values:
                raise GridValidationError(f"Value not in allowed choices for {self.key}")
            return
        if self.kind == "boolean":
            if not isinstance(value, bool):
                raise GridValidationError(f"Expected boolean for axis {self.key}")
            return
        raise GridValidationError(f"Unsupported axis type for {self.key}: {self.kind}")

    def clamp_int(self, candidate: int) -> int:
        if self.kind != "integer_range":
            raise GridValidationError(f"Axis {self.key} is not integer_range")
        if isinstance(candidate, bool) or not isinstance(candidate, int):
            raise GridValidationError(f"Candidate for {self.key} must be integer")
        low = int(self.axis["low"])
        high = int(self.axis["high"])
        if candidate < low:
            return low
        if candidate > high:
            return high
        return candidate

    def clamp_float(self, candidate: float) -> float:
        if self.kind != "float_range":
            raise GridValidationError(f"Axis {self.key} is not float_range")
        if isinstance(candidate, bool) or not isinstance(candidate, (int, float)):
            raise GridValidationError(f"Candidate for {self.key} must be numeric")
        value = float(candidate)
        low = float(self.axis["low"])
        high = float(self.axis["high"])
        if value < low:
            return low
        if value > high:
            return high
        return value


class GridLedger:
    """Tracks cell lifecycle states and prevents promoting unverified cells."""

    def __init__(self, lifecycle_order: List[str], entries: Mapping[str, Any]) -> None:
        self._lifecycle = [str(state) for state in lifecycle_order]
        if not self._lifecycle:
            raise GridValidationError("Ledger lifecycle order cannot be empty")
        self._entries: Dict[str, Dict[str, Any]] = {}
        for cell_id, payload in entries.items():
            record = copy.deepcopy(dict(payload))
            state = str(record.get("state", ""))
            if state not in self._lifecycle:
                raise GridValidationError(f"Invalid lifecycle state for {cell_id}: {state}")
            self._entries[str(cell_id)] = record

    @property
    def lifecycle_order(self) -> List[str]:
        return list(self._lifecycle)

    def get_state(self, cell_id: str) -> str:
        if cell_id not in self._entries:
            raise GridValidationError(f"Unknown ledger cell: {cell_id}")
        return str(self._entries[cell_id]["state"])

    def can_transition(self, current_state: str, target_state: str) -> bool:
        if current_state not in self._lifecycle or target_state not in self._lifecycle:
            return False
        current_idx = self._lifecycle.index(current_state)
        target_idx = self._lifecycle.index(target_state)
        return target_idx == current_idx + 1

    def register_cell(self, cell_id: str, regime: str, evidence: str = "") -> None:
        if cell_id in self._entries:
            raise GridValidationError(f"Ledger cell already registered: {cell_id}")
        self._entries[cell_id] = {
            "state": self._lifecycle[0],
            "regime": regime,
            "evidence": evidence,
            "cost_ms": 0.0,
        }

    def transition(
        self,
        cell_id: str,
        target_state: str,
        evidence: str = "",
        cost_ms: Optional[float] = None,
    ) -> str:
        if cell_id not in self._entries:
            raise GridValidationError(f"Unknown ledger cell: {cell_id}")
        current_state = self.get_state(cell_id)
        if not self.can_transition(current_state, target_state):
            raise GridValidationError(
                f"Illegal transition for {cell_id}: {current_state} -> {target_state}"
            )
        record = self._entries[cell_id]
        record["state"] = target_state
        if evidence:
            record["evidence"] = evidence
        if cost_ms is not None:
            if cost_ms < 0.0:
                raise GridValidationError("Observed cost_ms cannot be negative")
            record["cost_ms"] = float(cost_ms)
        return target_state

    def summary(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {state: 0 for state in self._lifecycle}
        for record in self._entries.values():
            state = str(record["state"])
            counts[state] = counts[state] + 1
        return {
            "cell_count": len(self._entries),
            "counts_by_state": counts,
            "cells": copy.deepcopy(self._entries),
        }


class NodeGrid:
    """Multi-dimensional configuration grid with clamping and boundary expansion."""

    def __init__(self, spec: Mapping[str, Any]) -> None:
        self._spec: Dict[str, Any] = copy.deepcopy(dict(spec))
        self._parameters: Dict[str, Dict[str, Any]] = self._spec.get("parameters", {})
        self._constraints: List[Dict[str, Any]] = self._spec.get("constraints", [])
        self._regimes: Dict[str, Dict[str, Any]] = self._spec.get("regimes", {})
        self._ledger_raw: Dict[str, Dict[str, Any]] = self._spec.get("ledger", {})
        self.validate()
        self._ledger = GridLedger(self.get_list("grid_ledger_lifecycle"), self._ledger_raw)

    @classmethod
    def from_file(cls, path: str | Path) -> "NodeGrid":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise GridValidationError("Grid specification JSON must be an object")
        return cls(raw)

    @property
    def schema_id(self) -> str:
        return str(self._spec.get("schema_id", ""))

    @property
    def generation(self) -> int:
        return int(self._spec.get("generation", 1))

    @property
    def active_cell_id(self) -> str:
        return str(self._spec.get("active_cell_id", ""))

    @property
    def ledger(self) -> GridLedger:
        return self._ledger

    @property
    def parameter_keys(self) -> List[str]:
        return list(self._parameters.keys())

    @property
    def regime_names(self) -> List[str]:
        return list(self._regimes.keys())

    def bounds(self, key: str) -> ParameterBounds:
        if key not in self._parameters:
            raise GridValidationError(f"Unknown parameter axis: {key}")
        return ParameterBounds(key, self._parameters[key])

    def get(self, key: str) -> Any:
        if key not in self._parameters:
            raise GridValidationError(f"Unknown parameter axis: {key}")
        return copy.deepcopy(self._parameters[key]["active"])

    def get_int(self, key: str) -> int:
        value = self.get(key)
        if isinstance(value, bool) or not isinstance(value, int):
            raise GridValidationError(f"Parameter is not integer: {key}")
        return value

    def get_float(self, key: str) -> float:
        value = self.get(key)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise GridValidationError(f"Parameter is not float: {key}")
        return float(value)

    def get_bool(self, key: str) -> bool:
        value = self.get(key)
        if not isinstance(value, bool):
            raise GridValidationError(f"Parameter is not boolean: {key}")
        return value

    def get_str(self, key: str) -> str:
        value = self.get(key)
        if not isinstance(value, str):
            raise GridValidationError(f"Parameter is not string: {key}")
        return value

    def get_list(self, key: str) -> List[Any]:
        value = self.get(key)
        if not isinstance(value, list):
            raise GridValidationError(f"Parameter is not list: {key}")
        return list(value)

    def clamp_int(self, key: str, candidate: int) -> int:
        return self.bounds(key).clamp_int(candidate)

    def clamp_float(self, key: str, candidate: float) -> float:
        return self.bounds(key).clamp_float(candidate)

    def clamp_overrides(self, overrides: Mapping[str, Any]) -> Dict[str, Any]:
        resolved: Dict[str, Any] = {}
        for key, value in overrides.items():
            bound = self.bounds(key)
            if bound.kind == "integer_range":
                resolved[key] = bound.clamp_int(int(value))
            elif bound.kind == "float_range":
                resolved[key] = bound.clamp_float(float(value))
            else:
                bound.validate_value(value)
                resolved[key] = copy.deepcopy(value)
        return resolved

    def with_overrides(
        self,
        overrides: Mapping[str, Any],
        active_cell_id: Optional[str] = None,
    ) -> "NodeGrid":
        updated = copy.deepcopy(self._spec)
        clamped = self.clamp_overrides(overrides)
        for key, value in clamped.items():
            updated["parameters"][key]["active"] = value
        if active_cell_id is not None:
            updated["active_cell_id"] = active_cell_id
        return NodeGrid(updated)

    def select_regime(self, regime_name: str) -> "NodeGrid":
        if regime_name not in self._regimes:
            raise GridValidationError(f"Unknown regime: {regime_name}")
        regime = self._regimes[regime_name]
        overrides = regime.get("overrides", {})
        cell_id = str(regime.get("cell_id", self.active_cell_id))
        return self.with_overrides(overrides, active_cell_id=cell_id)

    def validate(self) -> None:
        if not self._parameters:
            raise GridValidationError("NodeGrid must declare at least one parameter axis")
        for key, axis in self._parameters.items():
            if not isinstance(axis, dict):
                raise GridValidationError(f"Axis spec for {key} must be an object")
            if "active" not in axis:
                raise GridValidationError(f"Missing active value for {key}")
            kind = axis.get("type")
            if kind == "integer_range":
                low = axis.get("low")
                high = axis.get("high")
                if isinstance(low, bool) or not isinstance(low, int):
                    raise GridValidationError(f"Invalid integer low bound for {key}")
                if isinstance(high, bool) or not isinstance(high, int):
                    raise GridValidationError(f"Invalid integer high bound for {key}")
                if low > high:
                    raise GridValidationError(f"Inverted integer range for {key}")
            elif kind == "float_range":
                low = axis.get("low")
                high = axis.get("high")
                if isinstance(low, bool) or not isinstance(low, (int, float)):
                    raise GridValidationError(f"Invalid float low bound for {key}")
                if isinstance(high, bool) or not isinstance(high, (int, float)):
                    raise GridValidationError(f"Invalid float high bound for {key}")
                if float(low) > float(high):
                    raise GridValidationError(f"Inverted float range for {key}")
            elif kind == "choice":
                values = axis.get("values")
                if not isinstance(values, list) or not values:
                    raise GridValidationError(f"Choice axis {key} requires non-empty values")
            elif kind == "boolean":
                pass
            else:
                raise GridValidationError(f"Unsupported axis type for {key}: {kind}")
            ParameterBounds(key, axis).validate_value(axis["active"])

        for rule in self._constraints:
            kind = rule.get("kind")
            left = self.get(str(rule["left"]))
            right = self.get(str(rule["right"]))
            if kind == "greater_or_equal" and not (left >= right):
                raise GridValidationError(f"Constraint failed: {rule.get('id')}")
            if kind != "greater_or_equal":
                raise GridValidationError(f"Unsupported constraint kind: {kind}")

        for regime_name, regime in self._regimes.items():
            overrides = regime.get("overrides", {})
            if not isinstance(overrides, dict):
                raise GridValidationError(f"Regime {regime_name} overrides must be an object")
            for key, value in overrides.items():
                self.bounds(key).validate_value(value)

    def expand_boundary_if_saturated(self, key: str, observed_optimum: int) -> "NodeGrid":
        bound = self.bounds(key)
        if bound.kind != "integer_range":
            raise GridValidationError(f"Cannot expand non-integer axis: {key}")
        low = int(bound.axis["low"])
        high = int(bound.axis["high"])
        multiplier = self.get_int("expansion_step_multiplier")
        updated = copy.deepcopy(self._spec)
        if observed_optimum >= high and high > 0:
            updated["parameters"][key]["high"] = high * multiplier
            updated["generation"] = self.generation + 1
            return NodeGrid(updated)
        if observed_optimum <= low and low > 0:
            new_low = low // multiplier
            updated["parameters"][key]["low"] = max(0, new_low)
            updated["generation"] = self.generation + 1
            return NodeGrid(updated)
        return self

    def to_dict(self) -> Dict[str, Any]:
        exported = copy.deepcopy(self._spec)
        exported["ledger"] = self._ledger.summary()["cells"]
        return exported

    def active_values(self) -> Dict[str, Any]:
        return {key: copy.deepcopy(axis["active"]) for key, axis in self._parameters.items()}

    def status_summary(self) -> Dict[str, Any]:
        return {
            "schema_id": self.schema_id,
            "generation": self.generation,
            "active_cell_id": self.active_cell_id,
            "axis_count": len(self._parameters),
            "constraint_count": len(self._constraints),
            "constraints_passed": True,
            "regimes": self.regime_names,
            "lifecycle_order": self._ledger.lifecycle_order,
            "ledger": self._ledger.summary(),
            "parameters": self.active_values(),
        }


def resolve_default_grid_path() -> Path:
    """Resolve config/replay_grid.json via env override or package root."""
    env_override = os.environ.get("REPLAY_DIFF_GRID_PATH", "")
    if env_override:
        candidate = Path(env_override).expanduser().resolve()
        if candidate.is_file():
            return candidate
        raise FileNotFoundError(f"REPLAY_DIFF_GRID_PATH does not exist: {candidate}")
    pkg_candidate = Path(__file__).resolve().parent / "config" / "replay_grid.json"
    if pkg_candidate.is_file():
        return pkg_candidate
    repo_candidate = Path(__file__).resolve().parent.parent.parent / "config" / "replay_grid.json"
    if repo_candidate.is_file():
        return repo_candidate
    raise FileNotFoundError(f"Default replay grid not found: {repo_candidate}")


def load_default_grid(grid_path: Optional[str | Path] = None) -> NodeGrid:
    """Load the default or explicitly specified validated NodeGrid."""
    if grid_path is not None:
        return NodeGrid.from_file(Path(grid_path).expanduser().resolve())
    return NodeGrid.from_file(resolve_default_grid_path())
