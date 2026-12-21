"""Computer-Use computer_use_tape.jsonl RFC 8785 JCS hash-chain verifier and 0-100 stage confidence drift bisector."""

from __future__ import annotations

import hmac
import json
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from .grid_runtime import NodeGrid, load_default_grid
from .jcs_canonical import compute_jcs_digest


class ComputerUseTapeError(ValueError):
    """Raised when a computer_use_tape.jsonl file or step payload is malformed."""


def _resolve_grid(grid: Optional[NodeGrid]) -> NodeGrid:
    return grid if grid is not None else load_default_grid()


def _clamp_analog(value: float, scale_max: float) -> float:
    if value < 0.0:
        return 0.0
    if value > scale_max:
        return scale_max
    return value


def _extract_step_confidence(step: Mapping[str, Any], scale_max: float) -> float:
    if "step_confidence_0_100" in step and step["step_confidence_0_100"] is not None:
        return _clamp_analog(float(step["step_confidence_0_100"]), scale_max)
    vec = step.get("analog_confidence_vector")
    if isinstance(vec, Mapping) and vec.get("step_confidence_0_100") is not None:
        return _clamp_analog(float(vec["step_confidence_0_100"]), scale_max)
    return 0.0


def _extract_axis_map(step: Mapping[str, Any], axes: Sequence[str], scale_max: float) -> Dict[str, float]:
    vec = step.get("analog_confidence_vector")
    source = vec if isinstance(vec, Mapping) else {}
    out: Dict[str, float] = {}
    for axis in axes:
        if axis in source and source[axis] is not None:
            out[axis] = _clamp_analog(float(source[axis]), scale_max)
        elif axis in step and step[axis] is not None:
            out[axis] = _clamp_analog(float(step[axis]), scale_max)
    return out


def build_computer_use_tape_step(
    step_core: Mapping[str, Any],
    prev_step_sha256: str,
    *,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Seal one Computer-Use tape step with RFC 8785 JCS SHA-256 chaining."""
    active_grid = _resolve_grid(grid)
    schema_id = active_grid.get_str("computer_use_tape_step_schema_id")
    hex_len = active_grid.get_int("computer_use_sha256_hex_length")

    body: Dict[str, Any] = {k: v for k, v in step_core.items() if k != "step_sha256"}
    body.setdefault("schema_id", schema_id)
    body["prev_step_sha256"] = str(prev_step_sha256)
    step_sha = compute_jcs_digest(body, grid=active_grid)[:hex_len]
    return {**body, "step_sha256": step_sha}


def seal_computer_use_tape(
    steps: Sequence[Mapping[str, Any]],
    *,
    grid: Optional[NodeGrid] = None,
) -> List[Dict[str, Any]]:
    """Hash-chain an ordered list of Computer-Use steps using RFC 8785 JCS SHA-256."""
    active_grid = _resolve_grid(grid)
    fill_char = active_grid.get_str("computer_use_genesis_fill_char")
    hex_len = active_grid.get_int("computer_use_sha256_hex_length")
    prev_hash = fill_char * hex_len

    sealed: List[Dict[str, Any]] = []
    for idx, raw in enumerate(steps):
        core = dict(raw)
        core.setdefault("step_index", idx)
        entry = build_computer_use_tape_step(core, prev_hash, grid=active_grid)
        sealed.append(entry)
        prev_hash = str(entry["step_sha256"])
    return sealed


def load_computer_use_tape_jsonl(
    source: str | Path,
    *,
    grid: Optional[NodeGrid] = None,
) -> List[Dict[str, Any]]:
    """Load computer_use_tape.jsonl from a file path or JSONL text string."""
    active_grid = _resolve_grid(grid)
    max_steps = active_grid.get_int("computer_use_max_tape_steps")

    if isinstance(source, Path):
        raw_text = source.read_text(encoding="utf-8")
    else:
        candidate = Path(source)
        if "\n" not in source and candidate.is_file():
            raw_text = candidate.read_text(encoding="utf-8")
        else:
            raw_text = source

    steps: List[Dict[str, Any]] = []
    for line_no, raw_line in enumerate(raw_text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped:
            continue
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ComputerUseTapeError(f"Malformed JSON on tape line {line_no}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ComputerUseTapeError(f"Tape line {line_no} must be a JSON object")
        steps.append(parsed)
        if len(steps) > max_steps:
            raise ComputerUseTapeError(f"Tape exceeds configured computer_use_max_tape_steps ({max_steps})")
    return steps


def verify_computer_use_tape_chain(
    steps: Sequence[Mapping[str, Any]],
    *,
    usable_floor_override: Optional[float] = None,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Verify RFC 8785 JCS SHA-256 hash chain and 0-100 stage confidence posture of a Computer-Use tape."""
    active_grid = _resolve_grid(grid)
    expected_schema = active_grid.get_str("computer_use_tape_step_schema_id")
    fill_char = active_grid.get_str("computer_use_genesis_fill_char")
    hex_len = active_grid.get_int("computer_use_sha256_hex_length")
    scale_max = active_grid.get_float("computer_use_analog_scale_max")
    digits = active_grid.get_int("computer_use_round_digits")
    default_floor = active_grid.get_float("computer_use_default_usable_confidence_0_100")
    usable_floor = (
        default_floor
        if usable_floor_override is None
        else _clamp_analog(float(usable_floor_override), scale_max)
    )

    genesis = fill_char * hex_len
    expected_prev = genesis
    violations: List[Dict[str, Any]] = []
    confidences: List[float] = []
    below_floor_ids: List[str] = []
    handoff_halt_ids: List[str] = []
    head_sha = genesis

    for idx, step in enumerate(steps):
        if not isinstance(step, Mapping):
            violations.append({"step_index": idx, "code": "invalid_step_object"})
            continue

        step_id = str(step.get("step_id") or f"step_{idx}")
        schema_id = str(step.get("schema_id") or "")
        if schema_id != expected_schema:
            violations.append(
                {
                    "step_index": idx,
                    "step_id": step_id,
                    "code": "schema_id_mismatch",
                    "expected": expected_schema,
                    "actual": schema_id,
                }
            )

        raw_idx = step.get("step_index")
        if isinstance(raw_idx, bool) or raw_idx != idx:
            violations.append(
                {
                    "step_index": idx,
                    "step_id": step_id,
                    "code": "non_monotonic_step_index",
                    "expected": idx,
                    "actual": raw_idx,
                }
            )

        recorded_prev = str(step.get("prev_step_sha256") or "")
        if not hmac.compare_digest(recorded_prev, expected_prev):
            violations.append(
                {
                    "step_index": idx,
                    "step_id": step_id,
                    "code": "prev_step_sha256_mismatch",
                    "expected": expected_prev,
                    "actual": recorded_prev,
                }
            )

        recorded_sha = str(step.get("step_sha256") or "")
        step_core = {k: v for k, v in step.items() if k != "step_sha256"}
        computed_sha = compute_jcs_digest(step_core, grid=active_grid)[:hex_len]
        if not recorded_sha or not hmac.compare_digest(recorded_sha, computed_sha):
            violations.append(
                {
                    "step_index": idx,
                    "step_id": step_id,
                    "code": "step_sha256_mismatch",
                    "expected": computed_sha,
                    "actual": recorded_sha,
                }
            )

        expected_prev = recorded_sha if recorded_sha else computed_sha
        head_sha = expected_prev

        step_conf = _extract_step_confidence(step, scale_max)
        confidences.append(step_conf)
        if step_conf < usable_floor:
            below_floor_ids.append(step_id)
        if str(step.get("handoff_state") or "") == "human_handoff_required":
            handoff_halt_ids.append(step_id)

    total = len(steps)
    mean_conf = 0.0 if not confidences else round(sum(confidences) / float(len(confidences)), digits)
    min_conf = 0.0 if not confidences else round(min(confidences), digits)
    usable_count = total - len(below_floor_ids)

    report: Dict[str, Any] = {
        "schema_id": "universal.computer_use_tape_verification.v1",
        "canonicalization": "RFC8785-JCS",
        "chain_valid": len(violations) == 0,
        "step_count": total,
        "genesis_sha256": genesis,
        "head_step_sha256": head_sha,
        "violation_count": len(violations),
        "violations": violations,
        "analog_confidence_summary": {
            "scale_max": scale_max,
            "usable_confidence_floor_0_100": round(usable_floor, digits),
            "mean_confidence_0_100": mean_conf,
            "min_confidence_0_100": min_conf,
            "usable_step_count": usable_count,
            "below_floor_step_count": len(below_floor_ids),
            "below_floor_step_ids": below_floor_ids,
            "handoff_halt_step_ids": handoff_halt_ids,
        },
    }
    report["verification_sha256"] = compute_jcs_digest(report, grid=active_grid)[:hex_len]
    return report


def _step_drift_detail(
    base_step: Mapping[str, Any],
    cand_step: Mapping[str, Any],
    *,
    drift_threshold: float,
    usable_floor: float,
    axes: Sequence[str],
    scale_max: float,
    digits: int,
) -> Tuple[bool, Dict[str, Any]]:
    base_conf = _extract_step_confidence(base_step, scale_max)
    cand_conf = _extract_step_confidence(cand_step, scale_max)
    delta = round(cand_conf - base_conf, digits)
    base_axes = _extract_axis_map(base_step, axes, scale_max)
    cand_axes = _extract_axis_map(cand_step, axes, scale_max)

    regressed_axes: List[Dict[str, Any]] = []
    for axis in axes:
        if axis in base_axes and axis in cand_axes:
            axis_delta = round(cand_axes[axis] - base_axes[axis], digits)
            if (base_axes[axis] - cand_axes[axis]) > drift_threshold:
                regressed_axes.append(
                    {
                        "axis": axis,
                        "baseline_0_100": round(base_axes[axis], digits),
                        "candidate_0_100": round(cand_axes[axis], digits),
                        "delta_0_100": axis_delta,
                    }
                )

    base_handoff = str(base_step.get("handoff_state") or "clear")
    cand_handoff = str(cand_step.get("handoff_state") or "clear")
    handoff_regressed = base_handoff != cand_handoff and cand_handoff == "human_handoff_required"
    dropped_below_floor = cand_conf < usable_floor and base_conf >= usable_floor
    overall_regressed = (base_conf - cand_conf) > drift_threshold

    drifted = bool(overall_regressed or dropped_below_floor or regressed_axes or handoff_regressed)
    reasons: List[str] = []
    if overall_regressed:
        reasons.append("step_confidence_drop_exceeds_threshold")
    if dropped_below_floor:
        reasons.append("dropped_below_usable_confidence_floor")
    if regressed_axes:
        reasons.append("analog_axis_regression")
    if handoff_regressed:
        reasons.append("new_human_handoff_halt")

    return drifted, {
        "step_index": int(cand_step.get("step_index", 0)),
        "step_id": str(cand_step.get("step_id") or ""),
        "stage": str(cand_step.get("stage") or ""),
        "baseline_confidence_0_100": round(base_conf, digits),
        "candidate_confidence_0_100": round(cand_conf, digits),
        "confidence_delta_0_100": delta,
        "baseline_handoff_state": base_handoff,
        "candidate_handoff_state": cand_handoff,
        "regressed_axes": regressed_axes,
        "reasons": reasons,
    }


def bisect_computer_use_confidence_drift(
    baseline_steps: Sequence[Mapping[str, Any]],
    candidate_steps: Sequence[Mapping[str, Any]],
    *,
    drift_threshold_0_100: Optional[float] = None,
    usable_floor_override: Optional[float] = None,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Binary-search two Computer-Use JCS tapes to pinpoint the first stage with 0-100 confidence drift."""
    active_grid = _resolve_grid(grid)
    scale_max = active_grid.get_float("computer_use_analog_scale_max")
    digits = active_grid.get_int("computer_use_round_digits")
    hex_len = active_grid.get_int("computer_use_sha256_hex_length")
    mid_div = active_grid.get_int("midpoint_divisor")
    axes = [str(a) for a in active_grid.get_list("computer_use_confidence_axes")]

    usable_floor = (
        active_grid.get_float("computer_use_default_usable_confidence_0_100")
        if usable_floor_override is None
        else _clamp_analog(float(usable_floor_override), scale_max)
    )
    drift_threshold = (
        active_grid.get_float("computer_use_confidence_drift_threshold_0_100")
        if drift_threshold_0_100 is None
        else _clamp_analog(float(drift_threshold_0_100), scale_max)
    )

    base_ver = verify_computer_use_tape_chain(baseline_steps, usable_floor_override=usable_floor, grid=active_grid)
    cand_ver = verify_computer_use_tape_chain(candidate_steps, usable_floor_override=usable_floor, grid=active_grid)

    shared_len = min(len(baseline_steps), len(candidate_steps))
    per_step_flags: List[bool] = []
    per_step_details: List[Dict[str, Any]] = []
    cumulative_drifted: List[bool] = []
    seen_drift = False

    for idx in range(shared_len):
        drifted, detail = _step_drift_detail(
            baseline_steps[idx],
            candidate_steps[idx],
            drift_threshold=drift_threshold,
            usable_floor=usable_floor,
            axes=axes,
            scale_max=scale_max,
            digits=digits,
        )
        per_step_flags.append(drifted)
        per_step_details.append(detail)
        if drifted:
            seen_drift = True
        cumulative_drifted.append(seen_drift)

    probes: List[Dict[str, Any]] = []
    first_drift_idx: Optional[int] = None

    if shared_len > 0 and cumulative_drifted[-1]:
        lo = 0
        hi = shared_len - 1
        while lo <= hi:
            mid = (lo + hi) // mid_div
            has_prefix_drift = cumulative_drifted[mid]
            probes.append(
                {
                    "probe_step_index": mid,
                    "step_id": per_step_details[mid]["step_id"],
                    "stage": per_step_details[mid]["stage"],
                    "prefix_drift_detected": has_prefix_drift,
                    "candidate_confidence_0_100": per_step_details[mid]["candidate_confidence_0_100"],
                }
            )
            if has_prefix_drift:
                first_drift_idx = mid
                hi = mid - 1
            else:
                lo = mid + 1

    first_detail = None if first_drift_idx is None else per_step_details[first_drift_idx]
    preceding_id = (
        None
        if first_drift_idx is None or first_drift_idx == 0
        else per_step_details[first_drift_idx - 1]["step_id"]
    )
    length_mismatch = len(baseline_steps) != len(candidate_steps)

    report: Dict[str, Any] = {
        "schema_id": "universal.computer_use_confidence_drift_bisect.v1",
        "canonicalization": "RFC8785-JCS",
        "baseline_step_count": len(baseline_steps),
        "candidate_step_count": len(candidate_steps),
        "shared_step_count": shared_len,
        "length_mismatch": length_mismatch,
        "baseline_chain_valid": bool(base_ver["chain_valid"]),
        "candidate_chain_valid": bool(cand_ver["chain_valid"]),
        "usable_confidence_floor_0_100": round(usable_floor, digits),
        "drift_threshold_0_100": round(drift_threshold, digits),
        "drift_detected": first_drift_idx is not None,
        "first_drift_step_index": first_drift_idx,
        "first_drift_step_id": None if first_detail is None else first_detail["step_id"],
        "first_drift_stage": None if first_detail is None else first_detail["stage"],
        "preceding_healthy_step_id": preceding_id,
        "first_drift_detail": first_detail,
        "total_drifted_steps": sum(1 for flag in per_step_flags if flag),
        "probe_count": len(probes),
        "probes": probes,
    }
    report["report_sha256"] = compute_jcs_digest(report, grid=active_grid)[:hex_len]
    return report
