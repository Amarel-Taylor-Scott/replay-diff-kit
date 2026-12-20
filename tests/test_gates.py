"""Tests for AST numeric, domain-agnostic naming, pure-helper, and zero-em-dash gates."""

from __future__ import annotations

from pathlib import Path

from replay_diff_kit.gates import (
    DomainAgnosticNamingGate,
    PureHelperContractGate,
    ZeroEmDashGate,
    ZeroHardcodedValuesAstGate,
    run_all_gates,
)
from replay_diff_kit.grid_runtime import load_default_grid


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_all_repo_gates_pass() -> None:
    report = run_all_gates(REPO_ROOT)
    assert report["passed"] is True, report["violations"]
    assert report["violation_count"] == 0


def test_ast_numeric_gate_allows_identities_and_rejects_magic_literals() -> None:
    gate = ZeroHardcodedValuesAstGate()
    clean = "a = 0\nb = 1\nc = -1\nd = 0.0\ne = 1.0\nf = True\ng = []\n"
    assert gate.scan_source(clean, "clean.py") == []

    dirty = "x = 42\ny = -3.5\nz = 2\nw = 1 + 2j\n"
    violations = gate.scan_source(dirty, "dirty.py")
    assert len(violations) == 4


def test_naming_gate_rejects_industry_tokens() -> None:
    grid = load_default_grid()
    gate = DomainAgnosticNamingGate(grid.get_list("forbidden_naming_tokens"))
    assert gate.check_text("tape_digest_ledger", "ok.py", "tape_digest_ledger") == []
    bad = gate.check_text("RealEstateMortgageRouter", "bad.py", "RealEstateMortgageRouter")
    assert len(bad) >= 2


def test_pure_helper_gate_passes_on_repo() -> None:
    grid = load_default_grid()
    gate = PureHelperContractGate(grid)
    assert gate.scan_repo(REPO_ROOT) == []


def test_zero_em_dash_gate_detects_em_dash() -> None:
    gate = ZeroEmDashGate()
    assert gate.scan_text("plain ascii - ok\n", "doc.md") == []
    bad = gate.scan_text("bad " + "\u2014" + " line\n", "doc.md")
    assert len(bad) == 1
