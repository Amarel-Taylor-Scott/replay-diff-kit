"""End-to-end tests for replay-diff-kit CLI subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from replay_diff_kit.cli import main
from replay_diff_kit.tape import build_tape, fnv1a_32_hex


def test_cli_grid_status(capsys: object) -> None:
    rc = main(["grid-status", "--regime", "strict_precision"])
    assert rc == 0
    out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert out["constraints_passed"] is True
    assert out["parameters"]["hash_algorithm"] == "fnv1a_dual64"


def test_cli_validate_tape_valid_and_tampered(tmp_path: Path, capsys: object) -> None:
    tape = build_tape(
        seed=7,
        engine_version="cli-test",
        frames=[{"tick": 0, "input": {"k": 1}, "digest": fnv1a_32_hex("a")}],
    )
    tape_path = tmp_path / "tape.json"
    tape_path.write_text(json.dumps(tape), encoding="utf-8")
    assert main(["validate-tape", str(tape_path)]) == 0
    ok_payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert ok_payload["valid"] is True

    tape["seed"] = 8
    tape_path.write_text(json.dumps(tape), encoding="utf-8")
    assert main(["validate-tape", str(tape_path)]) == 2
    bad_payload = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert bad_payload["valid"] is False


def test_cli_diff_bisect_and_migrate(tmp_path: Path, capsys: object) -> None:
    left_path = tmp_path / "left.json"
    right_path = tmp_path / "right.json"
    left_path.write_text(json.dumps({"x": 1.0, "y": 2.0}), encoding="utf-8")
    right_path.write_text(json.dumps({"x": 3.0, "z": 9}), encoding="utf-8")
    assert main(["diff-snapshots", str(left_path), str(right_path)]) == 0
    diff_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert diff_out["equal"] is False
    assert diff_out["paths"] == ["x", "y", "z"]

    base_path = tmp_path / "base.json"
    cand_path = tmp_path / "cand.json"
    base_path.write_text(json.dumps({"0": "aa", "1": "bb", "2": "cc"}), encoding="utf-8")
    cand_path.write_text(json.dumps({"0": "aa", "1": "bb", "2": "dd"}), encoding="utf-8")
    assert main(["bisect", str(base_path), str(cand_path)]) == 0
    bisect_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert bisect_out["first_divergent_tick"] == 2
    assert main(["bisect", str(base_path), str(cand_path), "--fail-on-divergence"]) == 2
    capsys.readouterr()  # type: ignore[attr-defined]

    save_path = tmp_path / "save.json"
    out_path = tmp_path / "save_v3.json"
    save_path.write_text(
        json.dumps({"schema_version": 1, "engine_version": "e1", "step": 4, "data": {"v": 10}}),
        encoding="utf-8",
    )
    assert main(["migrate-save", str(save_path)]) == 0
    dry_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert dry_out["dry_run"] is True
    assert not out_path.exists()

    assert main(["migrate-save", str(save_path), "--apply", "--output", str(out_path)]) == 0
    apply_out = json.loads(capsys.readouterr().out)  # type: ignore[attr-defined]
    assert apply_out["dry_run"] is False
    assert apply_out["backup_verified"] is True
    assert json.loads(out_path.read_text(encoding="utf-8"))["schema_version"] == 3
