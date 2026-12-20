"""Standalone and live-parity tests for the optional evidence_core JCS adapter."""

from __future__ import annotations

import importlib
from pathlib import Path
from typing import Any

import pytest

from replay_diff_kit import (
    build_tape,
    canonical_json_rfc8785,
    compare_tape_canonicalization,
    is_evidence_core_available,
    seal_tape_jcs,
    sha256_hex,
)

SIBLING_EVIDENCE_CORE_SRC = Path(__file__).resolve().parents[2] / "evidence-core" / "src"


def _block_evidence_core(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = importlib.import_module

    def _guarded(name: str, package: str | None = None) -> Any:
        if name == "evidence_core" or name.startswith("evidence_core."):
            raise ModuleNotFoundError("No module named 'evidence_core'")
        return real_import(name, package)

    monkeypatch.setattr(importlib, "import_module", _guarded)


def test_standalone_fallback_without_evidence_core(monkeypatch: pytest.MonkeyPatch) -> None:
    _block_evidence_core(monkeypatch)
    assert is_evidence_core_available() is False

    sample = {
        "z": -0.0,
        "big": 1e21,
        "cjk": "\u65e5\u672c\u8a9e\u4e2d\u6587",
        "emoji": "\U0001f600",
    }
    text = canonical_json_rfc8785(sample)
    assert text == '{"big":1e+21,"cjk":"\u65e5\u672c\u8a9e\u4e2d\u6587","emoji":"\U0001f600","z":0}'

    with pytest.raises(RuntimeError, match="evidence-core"):
        canonical_json_rfc8785(sample, require_evidence_core=True)

    tape = build_tape(
        seed=7,
        engine_version="1.0.0",
        frames=[{"tick": 0, "input": {"val": -0.0, "label": "\U0001f600"}}],
    )
    seal = seal_tape_jcs(tape)
    assert seal["backend"] == "stdlib_json_fallback"
    assert seal["rfc8785_exact"] is False
    assert seal["tagged_digest"] == f"sha256:{seal['canonical_sha256']}"

    with pytest.raises(RuntimeError, match="evidence-core"):
        seal_tape_jcs(tape, algorithm="sha512")

    with pytest.raises(RuntimeError, match="evidence-core"):
        compare_tape_canonicalization(tape, require_evidence_core=True)

    cmp_res = compare_tape_canonicalization(tape)
    assert cmp_res["backend"] == "stdlib_json_fallback"
    assert cmp_res["equal"] is False
    assert cmp_res["diverges_on_key_order_or_number_format"] is True


def test_live_parity_with_evidence_core(monkeypatch: pytest.MonkeyPatch) -> None:
    if not SIBLING_EVIDENCE_CORE_SRC.is_dir():
        pytest.skip("Sibling evidence-core checkout not present in isolated environment")
    monkeypatch.syspath_prepend(str(SIBLING_EVIDENCE_CORE_SRC))
    ec = importlib.import_module("evidence_core")

    assert is_evidence_core_available() is True

    vectors = [
        -0.0,
        0,
        1e21,
        1e20,
        1e-6,
        1e-7,
        {"\ufffd": 1, "\ue000": 2, "\U0001f600": 3, "\U00010000": 4},
        {"cjk": "\u65e5\u672c\u8a9e\u4e2d\u6587\ud55c\uad6d\uc5b4", "emoji": "\U0001f600", "n": -0.0, "e": 1e21},
    ]
    for item in vectors:
        assert canonical_json_rfc8785(item) == ec.canonicalize(item)
        assert canonical_json_rfc8785(item, require_evidence_core=True) == ec.canonicalize(item)

    standard_tape = build_tape(
        seed=42,
        engine_version="1.2.3",
        frames=[{"tick": 0, "input": {"a": 1, "b": "ok"}}],
    )
    std_cmp = compare_tape_canonicalization(standard_tape, require_evidence_core=True)
    assert std_cmp["backend"] == "evidence_core"
    assert std_cmp["rfc8785_exact"] is True
    assert std_cmp["equal"] is True
    assert std_cmp["legacy_sha256"] == std_cmp["rfc8785_sha256"]

    tricky_tape = build_tape(
        seed=42,
        engine_version="1.2.3",
        frames=[
            {
                "tick": 0,
                "input": {
                    "\ufffd": "fffd",
                    "\ue000": "e000",
                    "\U0001f600": "emoji",
                    "\U00010000": "astral",
                    "neg_zero": -0.0,
                    "large": 1e21,
                    "twenty": 1e20,
                    "cjk": "\u65e5\u672c\u8a9e",
                },
            }
        ],
    )
    tricky_cmp = compare_tape_canonicalization(tricky_tape, require_evidence_core=True)
    assert tricky_cmp["equal"] is False
    assert tricky_cmp["diverges_on_key_order_or_number_format"] is True

    seal = seal_tape_jcs(tricky_tape, require_evidence_core=True)
    assert seal["backend"] == "evidence_core"
    assert seal["rfc8785_exact"] is True
    assert seal["canonical_sha256"] == sha256_hex(seal["canonical_text"])
    assert seal["tagged_digest"] == ec.digest_bytes(
        seal["canonical_text"].encode("utf-8"),
        algorithm="sha256",
    )
    assert seal["legacy_integrity_digest"] == tricky_tape["integrity_digest"]
    assert seal["canonical_sha256"] != seal["legacy_integrity_digest"]
