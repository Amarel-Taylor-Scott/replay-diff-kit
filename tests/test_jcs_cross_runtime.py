"""Cross-runtime Python + zero-dep ESM JS RFC 8785 JCS and volatile-path exclusion tests."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from replay_diff_kit import (
    JcsCanonicalizationError,
    canonicalize_jcs,
    canonicalize_jcs_bytes,
    compute_jcs_digest,
    diff_after_volatile_strip,
    format_jcs_number,
    format_jcs_string,
    strip_volatile_paths,
)
from replay_diff_kit.cli import main as cli_main

REPO_ROOT = Path(__file__).resolve().parents[1]
VECTORS_PATH = REPO_ROOT / "config" / "jcs_parity_vectors.json"
JS_MODULE_PATH = REPO_ROOT / "js" / "jcs.mjs"


def _load_vectors() -> dict:
    return json.loads(VECTORS_PATH.read_text(encoding="utf-8"))


def test_python_rfc8785_canonical_vectors_exact() -> None:
    vectors = _load_vectors()
    for vec in vectors["canonical_vectors"]:
        actual = canonicalize_jcs(vec["input"])
        assert actual == vec["expected"], f"mismatch on {vec['id']}"
        assert canonicalize_jcs_bytes(vec["input"]).decode("utf-8") == vec["expected"]


def test_python_volatile_path_exclusion_vectors_and_diff() -> None:
    vectors = _load_vectors()
    for vec in vectors["volatile_exclusion_vectors"]:
        paths = vec["volatile_paths"]
        left_jcs = canonicalize_jcs(vec["left"], volatile_paths=paths)
        right_jcs = canonicalize_jcs(vec["right"], volatile_paths=paths)
        assert left_jcs == vec["expected"]
        assert right_jcs == vec["expected"]
        assert compute_jcs_digest(vec["left"], volatile_paths=paths) == compute_jcs_digest(
            vec["right"], volatile_paths=paths
        )
        diff_res = diff_after_volatile_strip(vec["left"], vec["right"], volatile_paths=paths)
        assert diff_res["equal"] is True
        assert diff_res["left_jcs_sha256"] == diff_res["right_jcs_sha256"]


def test_python_and_node_esm_jcs_byte_for_byte_parity() -> None:
    node_bin = shutil.which("node")
    if not node_bin:
        pytest.skip("node runtime unavailable")

    js_script = f"""
import fs from "node:fs";
import {{ canonicalizeJcs, computeJcsDigestSha256 }} from {json.dumps(JS_MODULE_PATH.as_uri())};
const vectors = JSON.parse(fs.readFileSync({json.dumps(str(VECTORS_PATH))}, "utf8"));
const out = {{ canonical: {{}}, volatile: {{}} }};
for (const vec of vectors.canonical_vectors) {{
  const text = canonicalizeJcs(vec.input);
  const sha = await computeJcsDigestSha256(vec.input);
  out.canonical[vec.id] = {{ text, sha }};
}}
for (const vec of vectors.volatile_exclusion_vectors) {{
  const leftText = canonicalizeJcs(vec.left, {{ volatilePaths: vec.volatile_paths }});
  const rightText = canonicalizeJcs(vec.right, {{ volatilePaths: vec.volatile_paths }});
  const leftSha = await computeJcsDigestSha256(vec.left, {{ volatilePaths: vec.volatile_paths }});
  const rightSha = await computeJcsDigestSha256(vec.right, {{ volatilePaths: vec.volatile_paths }});
  out.volatile[vec.id] = {{ leftText, rightText, leftSha, rightSha }};
}}
process.stdout.write(JSON.stringify(out));
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", js_script],
        capture_output=True,
        text=True,
        check=True,
    )
    js_out = json.loads(proc.stdout)
    vectors = _load_vectors()

    for vec in vectors["canonical_vectors"]:
        py_text = canonicalize_jcs(vec["input"])
        py_sha = compute_jcs_digest(vec["input"])
        assert js_out["canonical"][vec["id"]]["text"] == py_text
        assert js_out["canonical"][vec["id"]]["sha"] == py_sha

    for vec in vectors["volatile_exclusion_vectors"]:
        paths = vec["volatile_paths"]
        py_left_text = canonicalize_jcs(vec["left"], volatile_paths=paths)
        py_left_sha = compute_jcs_digest(vec["left"], volatile_paths=paths)
        entry = js_out["volatile"][vec["id"]]
        assert entry["leftText"] == py_left_text
        assert entry["rightText"] == py_left_text
        assert entry["leftSha"] == py_left_sha
        assert entry["rightSha"] == py_left_sha


def test_jcs_errors_and_cli_canonicalize(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(JcsCanonicalizationError):
        format_jcs_number(float("nan"))
    with pytest.raises(JcsCanonicalizationError):
        format_jcs_number(float("inf"))
    with pytest.raises(JcsCanonicalizationError):
        format_jcs_string("\ud800")

    payload = {
        "timestamp": "2026-12-21T01:00:00Z",
        "metadata": {"run_id": "ephemeral", "mode": "det"},
        "frames": [{"tick": 0, "wall_clock_ms": 12.5, "val": -0.0}],
    }
    stripped = strip_volatile_paths(payload)
    assert "timestamp" not in stripped
    assert "run_id" not in stripped["metadata"]
    assert "wall_clock_ms" not in stripped["frames"][0]
    assert "timestamp" in payload

    doc_path = tmp_path / "sample.json"
    doc_path.write_text(json.dumps(payload), encoding="utf-8")
    rc = cli_main(["canonicalize-jcs", str(doc_path), "--use-default-exclusions"])
    assert rc == 0
    emitted = json.loads(capsys.readouterr().out)
    assert emitted["canonical_jcs"] == '{"frames":[{"tick":0,"val":0}],"metadata":{"mode":"det"}}'
    assert emitted["sha256"] == compute_jcs_digest(stripped)
