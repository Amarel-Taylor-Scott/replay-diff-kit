"""Tests for reversible JCS-preconditioned JSON Delta patches and OpenTelemetry span trace import."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from replay_diff_kit import (
    DeltaPatchError,
    TraceImportError,
    apply_delta_patch,
    bisect_traces,
    build_reversible_delta,
    compute_jcs_digest,
    extract_trace_bundle,
    invert_delta_patch,
    spans_to_tape,
    validate_tape,
)
from replay_diff_kit.cli import main as cli_main


def test_reversible_delta_roundtrip_and_algebraic_inversion() -> None:
    before = {
        "tick": 12,
        "entities": [{"id": "e1", "x": 4, "y": -2}],
        "flags": {"grounded": True, "shield": False},
        "legacy_token": "drop_me",
    }
    after = {
        "tick": 13,
        "entities": [{"id": "e1", "x": 9, "y": -2}, {"id": "e2", "x": 0, "y": 1}],
        "flags": {"grounded": False, "shield": False, "boost": 3},
    }

    delta = build_reversible_delta(before, after)
    assert delta["schema_id"] == "universal.reversible_delta_patch.v1"
    assert delta["op_count"] == len(delta["operations"])
    assert delta["op_count"] >= 3

    reconstructed_after = apply_delta_patch(before, delta)
    assert reconstructed_after == after
    assert compute_jcs_digest(reconstructed_after) == compute_jcs_digest(after)

    inverse = invert_delta_patch(delta)
    reconstructed_before = apply_delta_patch(after, inverse)
    assert reconstructed_before == before
    assert compute_jcs_digest(reconstructed_before) == compute_jcs_digest(before)

    # Also test direct invert=True convenience flag on apply_delta_patch
    assert apply_delta_patch(after, delta, invert=True) == before


def test_reversible_delta_replace_root_and_tamper_rejection() -> None:
    before = [1, 2, 3]
    after = {"replaced": True}
    delta = build_reversible_delta(before, after)
    assert apply_delta_patch(before, delta) == after
    assert apply_delta_patch(after, delta, invert=True) == before

    # Precondition mismatch fails closed
    with pytest.raises(DeltaPatchError, match="Pre-apply JCS SHA-256 mismatch"):
        apply_delta_patch([1, 2, 999], delta)

    # Tampered operation payload fails closed on delta_jcs_sha256 check
    tampered = json.loads(json.dumps(delta))
    tampered["operations"][0]["after"] = {"replaced": False}
    with pytest.raises(DeltaPatchError, match="integrity digest mismatch"):
        apply_delta_patch(before, tampered)


def test_otlp_resource_spans_to_sealed_tape_and_bisect() -> None:
    otlp_run_a = {
        "resourceSpans": [
            {
                "scopeSpans": [
                    {
                        "spans": [
                            {
                                "traceId": "trace-alpha",
                                "spanId": "sp-02",
                                "parentSpanId": "sp-01",
                                "name": "verify_signal",
                                "startTimeUnixNano": "1700000000200",
                                "status": {"code": "OK"},
                                "attributes": [
                                    {"key": "gen_ai.system", "value": {"stringValue": "edge_router"}},
                                    {"key": "gen_ai.response.confidence", "value": {"intValue": "92"}},
                                ],
                            },
                            {
                                "traceId": "trace-alpha",
                                "spanId": "sp-01",
                                "name": "ingest_query",
                                "startTimeUnixNano": "1700000000100",
                                "status": {"code": "OK"},
                                "attributes": [
                                    {"key": "query.depth", "value": {"intValue": 2}},
                                    {"key": "state.cursor", "value": {"stringValue": "init"}},
                                ],
                            },
                        ]
                    }
                ]
            }
        ]
    }

    otlp_run_b = json.loads(json.dumps(otlp_run_a))
    otlp_run_b["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["attributes"][1]["value"]["intValue"] = "41"

    tape_a = spans_to_tape(otlp_run_a, seed=7)
    tape_b = spans_to_tape(otlp_run_b, seed=7)

    assert validate_tape(tape_a.to_dict())["valid"] is True
    assert len(tape_a.frames) == 2
    # Ordered chronologically by startTimeUnixNano: sp-01 (tick 0) then sp-02 (tick 1)
    assert tape_a.frames[0]["input"]["span_name"] == "ingest_query"
    assert tape_a.frames[1]["input"]["span_name"] == "verify_signal"

    digests_a, snapshots_a = extract_trace_bundle(tape_a.to_dict())
    digests_b, snapshots_b = extract_trace_bundle(tape_b.to_dict())
    bisect_res = bisect_traces(
        digests_a,
        digests_b,
        baseline_snapshots=snapshots_a,
        candidate_snapshots=snapshots_b,
    )
    assert bisect_res["diverged"] is True
    assert bisect_res["first_divergent_tick"] == 1
    assert bisect_res["preceding_matching_tick"] == 0


def test_spans_to_tape_rejects_invalid_payload() -> None:
    with pytest.raises(TraceImportError):
        spans_to_tape({"unexpected": 123})


def test_cli_build_apply_delta_and_import_span_trace(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    before_p = tmp_path / "before.json"
    after_p = tmp_path / "after.json"
    patch_p = tmp_path / "patch.json"
    spans_p = tmp_path / "spans.json"
    tape_p = tmp_path / "imported_tape.json"

    before_doc = {"alpha": 10, "nested": {"keep": True, "old": "v1"}}
    after_doc = {"alpha": 25, "nested": {"keep": True, "fresh": "v2"}}
    before_p.write_text(json.dumps(before_doc), encoding="utf-8")
    after_p.write_text(json.dumps(after_doc), encoding="utf-8")

    assert cli_main(["build-delta", str(before_p), str(after_p), "--output", str(patch_p)]) == 0
    capsys.readouterr()
    assert patch_p.is_file()

    assert cli_main(["apply-delta", str(before_p), str(patch_p)]) == 0
    applied_out = json.loads(capsys.readouterr().out)
    assert applied_out == after_doc

    assert cli_main(["apply-delta", str(after_p), str(patch_p), "--invert"]) == 0
    reverted_out = json.loads(capsys.readouterr().out)
    assert reverted_out == before_doc

    spans_p.write_text(
        json.dumps([{"span_id": "s1", "name": "step_one", "start_time_ns": 10, "attributes": {"state.ok": True}}]),
        encoding="utf-8",
    )
    assert cli_main(["import-span-trace", str(spans_p), "--seed", "42", "--output", str(tape_p)]) == 0
    capsys.readouterr()
    imported_tape = json.loads(tape_p.read_text(encoding="utf-8"))
    assert validate_tape(imported_tape)["valid"] is True
    assert imported_tape["seed"] == 42
