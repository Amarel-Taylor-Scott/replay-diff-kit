"""Tests for Computer-Use computer_use_tape.jsonl RFC 8785 JCS chain verifier and 0-100 confidence drift bisector."""

from __future__ import annotations

import json
from pathlib import Path

from replay_diff_kit import (
    bisect_computer_use_confidence_drift,
    cli,
    load_computer_use_tape_jsonl,
    seal_computer_use_tape,
    verify_computer_use_tape_chain,
)


def _make_sample_journey(step_count: int = 12, *, drift_at: int | None = None, handoff_at: int | None = None) -> list[dict]:
    steps = []
    for idx in range(step_count):
        conf = 92.0 - (idx * 0.5)
        vis = 95.0
        inter = 93.0
        handoff = "clear"
        if drift_at is not None and idx >= drift_at:
            conf = 58.0
            vis = 52.0
            inter = 60.0
        if handoff_at is not None and idx == handoff_at:
            handoff = "human_handoff_required"
            conf = 0.0
        steps.append(
            {
                "schema_id": "universal.computer_use_tape_step.v1",
                "step_index": idx,
                "step_id": f"stage_{idx + 1:02d}",
                "stage": f"journey_stage_{idx + 1:02d}",
                "action": "som_click",
                "mode": "live_playwright",
                "handoff_state": handoff,
                "handoff_confidence_0_100": 100.0 if handoff == "clear" else 0.0,
                "matched_handoff_markers": [] if handoff == "clear" else ["turnstile"],
                "step_confidence_0_100": conf,
                "default_usable_confidence_0_100": 70.0,
                "usable_confidence_floor_0_100": 70.0,
                "delta_from_usable_confidence_0_100": round(conf - 70.0, 2),
                "analog_confidence_vector": {
                    "step_confidence_0_100": conf,
                    "visual_layout_confidence_0_100": vis,
                    "interaction_confidence_0_100": inter,
                    "console_cleanliness_0_100": 98.0,
                    "overflow_free_confidence_0_100": 100.0,
                    "analog_hygiene_confidence_0_100": 96.0,
                },
                "hygiene_violations": [],
                "telemetry": {"viewport": "desktop"},
            }
        )
    return seal_computer_use_tape(steps)


def _write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")


def test_computer_use_tape_jcs_chain_verification_and_tamper_detection(tmp_path: Path) -> None:
    sealed = _make_sample_journey(12)
    tape_path = tmp_path / "computer_use_tape.jsonl"
    _write_jsonl(tape_path, sealed)

    loaded = load_computer_use_tape_jsonl(tape_path)
    ver = verify_computer_use_tape_chain(loaded)
    assert ver["chain_valid"] is True
    assert ver["step_count"] == 12
    assert ver["violation_count"] == 0
    assert ver["analog_confidence_summary"]["usable_confidence_floor_0_100"] == 70.0
    assert ver["analog_confidence_summary"]["usable_step_count"] == 12
    assert ver["analog_confidence_summary"]["below_floor_step_count"] == 0
    assert len(ver["verification_sha256"]) == 64

    # Tamper payload in step 5 -> step_sha256 mismatch detected
    tampered = json.loads(json.dumps(loaded))
    tampered[5]["step_confidence_0_100"] = 99.0
    ver_bad = verify_computer_use_tape_chain(tampered)
    assert ver_bad["chain_valid"] is False
    assert any(v["code"] == "step_sha256_mismatch" and v["step_index"] == 5 for v in ver_bad["violations"])

    # Break prev_step_sha256 link at step 8 -> prev_step_sha256 mismatch detected
    broken_link = json.loads(json.dumps(loaded))
    broken_link[8]["prev_step_sha256"] = "f" * 64
    ver_link = verify_computer_use_tape_chain(broken_link)
    assert ver_link["chain_valid"] is False
    assert any(v["code"] == "prev_step_sha256_mismatch" and v["step_index"] == 8 for v in ver_link["violations"])


def test_bisect_computer_use_confidence_drift_pinpoints_exact_stage() -> None:
    baseline = _make_sample_journey(12)
    identical_report = bisect_computer_use_confidence_drift(baseline, baseline)
    assert identical_report["drift_detected"] is False
    assert identical_report["baseline_chain_valid"] is True
    assert identical_report["candidate_chain_valid"] is True
    assert identical_report["first_drift_step_index"] is None

    drifted = _make_sample_journey(12, drift_at=7)
    drift_report = bisect_computer_use_confidence_drift(baseline, drifted)
    assert drift_report["drift_detected"] is True
    assert drift_report["first_drift_step_index"] == 7
    assert drift_report["first_drift_step_id"] == "stage_08"
    assert drift_report["first_drift_stage"] == "journey_stage_08"
    assert drift_report["preceding_healthy_step_id"] == "stage_07"
    assert drift_report["probe_count"] <= 4
    detail = drift_report["first_drift_detail"]
    assert "dropped_below_usable_confidence_floor" in detail["reasons"]
    assert "step_confidence_drop_exceeds_threshold" in detail["reasons"]
    assert any(a["axis"] == "visual_layout_confidence_0_100" for a in detail["regressed_axes"])

    # Human handoff halt divergence
    handoff_tape = _make_sample_journey(12, handoff_at=4)
    handoff_report = bisect_computer_use_confidence_drift(baseline, handoff_tape)
    assert handoff_report["drift_detected"] is True
    assert handoff_report["first_drift_step_index"] == 4
    assert "new_human_handoff_halt" in handoff_report["first_drift_detail"]["reasons"]


def test_cli_verify_cu_tape_and_bisect_cu_drift(tmp_path: Path, capsys) -> None:
    base_path = tmp_path / "base.jsonl"
    cand_path = tmp_path / "cand.jsonl"
    bad_path = tmp_path / "tampered.jsonl"

    base_steps = _make_sample_journey(12)
    cand_steps = _make_sample_journey(12, drift_at=6)
    _write_jsonl(base_path, base_steps)
    _write_jsonl(cand_path, cand_steps)

    rc_ok = cli.main(["verify-cu-tape", str(base_path)])
    assert rc_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["chain_valid"] is True

    tampered = json.loads(json.dumps(base_steps))
    tampered[2]["action"] = "tampered_click"
    _write_jsonl(bad_path, tampered)
    rc_bad = cli.main(["verify-cu-tape", str(bad_path)])
    assert rc_bad == 2
    out_bad = json.loads(capsys.readouterr().out)
    assert out_bad["chain_valid"] is False

    rc_drift = cli.main(["bisect-cu-drift", str(base_path), str(cand_path), "--fail-on-drift"])
    assert rc_drift == 2
    out_drift = json.loads(capsys.readouterr().out)
    assert out_drift["drift_detected"] is True
    assert out_drift["first_drift_step_index"] == 6
