"""Tests for immutable input tape validation, FNV-1a hashing, and JS parity."""

from __future__ import annotations

import copy
import json
import shutil
import subprocess
from pathlib import Path

import pytest

from replay_diff_kit.grid_runtime import load_default_grid
from replay_diff_kit.tape import (
    InputTape,
    TapeValidationError,
    build_tape,
    extract_trace_bundle,
    fnv1a_32_hex,
    fnv1a_dual64_hex,
    fnv1a_tokens_hex,
    load_tape,
    save_tape,
    validate_tape,
)


REPO_ROOT = Path(__file__).resolve().parent.parent


def _sample_frames() -> list[dict]:
    return [
        {"tick": 0, "input": {"move_x": 0, "action": False}, "digest": fnv1a_32_hex("s0")},
        {"tick": 1, "input": {"move_x": 1, "action": False}, "digest": fnv1a_32_hex("s1")},
        {"tick": 2, "input": {"move_x": 1, "action": True}, "digest": fnv1a_32_hex("s2")},
    ]


def test_build_save_load_and_chunk_tape(tmp_path: Path) -> None:
    grid = load_default_grid()
    tape_dict = build_tape(
        seed=1337,
        engine_version="loop-0.1.0",
        tick_rate_hz=60,
        frames=_sample_frames(),
        metadata={"tag": "baseline"},
        grid=grid,
    )
    target = tmp_path / "tape.json"
    save_tape(target, tape_dict, grid=grid)
    loaded = load_tape(target, grid=grid)
    report = validate_tape(loaded, grid=grid)
    assert report["valid"] is True
    assert report["frame_count"] == 3
    assert report["first_tick"] == 0
    assert report["last_tick"] == 2
    assert len(report["integrity_digest"]) == 64

    tape_obj = InputTape.from_dict(loaded, grid=grid)
    chunks = list(tape_obj.iter_chunks(2))
    assert [len(chunk) for chunk in chunks] == [2, 1]


def test_tape_tamper_detection_fails_closed() -> None:
    base = build_tape(seed=99, engine_version="sim-1.0", frames=_sample_frames())

    tampered_input = copy.deepcopy(base)
    tampered_input["frames"][1]["input"]["move_x"] = -1
    with pytest.raises(TapeValidationError, match="digest mismatch"):
        validate_tape(tampered_input)

    tampered_seed = copy.deepcopy(base)
    tampered_seed["seed"] = 100
    with pytest.raises(TapeValidationError, match="digest mismatch"):
        validate_tape(tampered_seed)

    tampered_digest = copy.deepcopy(base)
    tampered_digest["integrity_digest"] = "0" * 64
    with pytest.raises(TapeValidationError, match="digest mismatch"):
        validate_tape(tampered_digest)


def test_tape_rejects_non_monotonic_ticks_and_bad_bounds() -> None:
    dup_frames = [
        {"tick": 5, "input": {"a": 1}},
        {"tick": 5, "input": {"a": 2}},
    ]
    with pytest.raises(TapeValidationError, match="strictly increasing"):
        build_tape(seed=1, engine_version="v1", frames=dup_frames)

    with pytest.raises(TapeValidationError, match="out of bounds"):
        build_tape(seed=1, engine_version="v1", tick_rate_hz=9999, frames=[])


def test_fnv1a_vectors_and_js_parity() -> None:
    assert fnv1a_32_hex("") == "811c9dc5"
    assert fnv1a_32_hex("a") == "e40c292c"
    assert fnv1a_32_hex("foobar") == "bf9cf968"
    assert fnv1a_tokens_hex(["step", 1337, 9]) == fnv1a_32_hex("step|1337|9|")

    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node not installed")

    script = """
import { createTapeRecorder, fnv1aDual64Hex, fnv1aHex, hashTokens } from './js/replay_tape.mjs';
const recorder = createTapeRecorder({
  seed: 42071,
  engineVersion: 'hybrid-0.1.0',
  tickRateHz: 60,
  hashMode: 'fnv1a_dual64',
  metadata: { source: 'js_helper' }
});
recorder.recordFrame(0, { x: 0, fire: false }, { tick: 0, pos: { x: 1, y: 2 } });
recorder.recordFrame(1, { x: 1, fire: true }, { tick: 1, pos: { x: 3, y: 4 } });
const sealed = await recorder.exportSealedTape();
console.log(JSON.stringify({
  sealed,
  h32: fnv1aHex('parity-check'),
  hTokens: hashTokens(['mode_a', 1337, 7]),
  hDual: fnv1aDual64Hex('{\"x\":1}', 12)
}));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", script],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    payload = json.loads(proc.stdout)
    report = validate_tape(payload["sealed"])
    assert report["valid"] is True
    assert payload["h32"] == fnv1a_32_hex("parity-check")
    assert payload["hTokens"] == fnv1a_tokens_hex(["mode_a", 1337, 7])
    assert payload["hDual"] == fnv1a_dual64_hex('{"x":1}', 12)


def test_extract_trace_bundle_supports_2d_and_3d_formats() -> None:
    digests_2d, _ = extract_trace_bundle([{"tick": 0, "hash": "aaaa"}, {"tick": 1, "hash": "bbbb"}])
    assert digests_2d == {0: "aaaa", 1: "bbbb"}

    digests_3d, snaps_3d = extract_trace_bundle(
        [{"frame": 0, "stateHash": "cccc", "state": {"pos": {"x": 1}}}]
    )
    assert digests_3d == {0: "cccc"}
    assert snaps_3d == {0: {"pos": {"x": 1}}}
