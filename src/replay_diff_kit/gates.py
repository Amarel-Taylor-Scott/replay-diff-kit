"""AST, naming, pure-helper, and zero-em-dash conformance gates."""

from __future__ import annotations

import ast
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set

from .grid_runtime import NodeGrid, load_default_grid


ALLOWED_NUMERIC_IDENTITIES: Set[Any] = {0, 1, -1, 0.0, 1.0}
EM_DASH_CHAR = "\u2014"
IGNORED_DIR_NAMES: Set[str] = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "node_modules",
}
SCANNED_TEXT_SUFFIXES: Sequence[str] = (
    ".py",
    ".js",
    ".mjs",
    ".json",
    ".md",
    ".yml",
    ".yaml",
    ".toml",
)
BLOCK_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT_RE = re.compile(r"//[^\n]*")
IDENTIFIER_SPLIT_RE = re.compile(r"[^a-zA-Z0-9]+")
CAMEL_SPLIT_RE = re.compile(r"(?<!^)(?=[A-Z])")


@dataclass(frozen=True)
class GateViolation:
    """Structured conformance gate failure."""

    gate: str
    path: str
    symbol: str
    detail: str

    def to_dict(self) -> Dict[str, str]:
        return asdict(self)


def _strip_js_comments(source: str) -> str:
    without_block = BLOCK_COMMENT_RE.sub("", source)
    return LINE_COMMENT_RE.sub("", without_block)


def _is_allowed_numeric(value: Any) -> bool:
    if isinstance(value, bool):
        return True
    if not isinstance(value, (int, float, complex)):
        return True
    if isinstance(value, complex):
        return False
    return value in ALLOWED_NUMERIC_IDENTITIES


def _normalize_identifier_tokens(text: str) -> List[str]:
    spaced = CAMEL_SPLIT_RE.sub("_", text)
    raw_parts = IDENTIFIER_SPLIT_RE.split(spaced.lower())
    return [part for part in raw_parts if part]


class ZeroHardcodedValuesAstGate:
    """Rejects inline numeric magic literals outside canonical identities."""

    gate_name = "ZeroHardcodedValuesAstGate"

    def scan_source(self, source: str, path_label: str) -> List[GateViolation]:
        tree = ast.parse(source, filename=path_label)
        violations: List[GateViolation] = []
        skip_constants: Set[int] = set()

        for node in ast.walk(tree):
            if (
                isinstance(node, ast.UnaryOp)
                and isinstance(node.op, ast.USub)
                and isinstance(node.operand, ast.Constant)
                and not isinstance(node.operand.value, bool)
                and isinstance(node.operand.value, (int, float))
            ):
                skip_constants.add(id(node.operand))
                negated = -node.operand.value
                if not _is_allowed_numeric(negated):
                    violations.append(
                        GateViolation(
                            gate=self.gate_name,
                            path=path_label,
                            symbol=f"line:{node.lineno}",
                            detail=f"Disallowed negated numeric literal: {negated}",
                        )
                    )

        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and id(node) not in skip_constants:
                if not _is_allowed_numeric(node.value):
                    violations.append(
                        GateViolation(
                            gate=self.gate_name,
                            path=path_label,
                            symbol=f"line:{node.lineno}",
                            detail=f"Disallowed numeric literal: {node.value!r}",
                        )
                    )
        return violations

    def scan_file(self, path: str | Path) -> List[GateViolation]:
        target = Path(path)
        return self.scan_source(target.read_text(encoding="utf-8"), str(target))

    def scan_directory(self, directory: str | Path) -> List[GateViolation]:
        target = Path(directory)
        violations: List[GateViolation] = []
        for py_file in sorted(target.glob("*.py")):
            violations.extend(self.scan_file(py_file))
        return violations


class DomainAgnosticNamingGate:
    """Rejects vertical or industry naming in code, schemas, and filenames."""

    gate_name = "DomainAgnosticNamingGate"

    def __init__(self, forbidden_tokens: Iterable[str]) -> None:
        self._forbidden = [token.lower() for token in forbidden_tokens if token]

    def check_text(self, text: str, path_label: str, symbol: str) -> List[GateViolation]:
        violations: List[GateViolation] = []
        lowered = text.lower()
        normalized_parts = _normalize_identifier_tokens(text)
        joined = "_".join(normalized_parts)
        tokens = set(normalized_parts)
        for banned in self._forbidden:
            if "_" in banned:
                if banned in lowered or banned in joined:
                    violations.append(
                        GateViolation(
                            gate=self.gate_name,
                            path=path_label,
                            symbol=symbol,
                            detail=f"Forbidden domain-coupled token: {banned}",
                        )
                    )
            elif banned in tokens:
                violations.append(
                    GateViolation(
                        gate=self.gate_name,
                        path=path_label,
                        symbol=symbol,
                        detail=f"Forbidden domain-coupled token: {banned}",
                    )
                )
        return violations

    def scan_python_symbols(self, path: Path) -> List[GateViolation]:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        violations: List[GateViolation] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                violations.extend(self.check_text(node.name, str(path), node.name))
        return violations

    def scan_json_keys_and_ids(self, path: Path) -> List[GateViolation]:
        raw = json.loads(path.read_text(encoding="utf-8"))
        violations: List[GateViolation] = []

        def _walk(obj: Any, prefix: str) -> None:
            if isinstance(obj, dict):
                for key, value in obj.items():
                    key_path = f"{prefix}.{key}" if prefix else str(key)
                    violations.extend(self.check_text(str(key), str(path), key_path))
                    if key in ("schema_id", "active_cell_id", "cell_id", "id") and isinstance(
                        value, str
                    ):
                        violations.extend(self.check_text(value, str(path), key_path))
                    if key not in ("forbidden_naming_tokens", "impure_js_tokens"):
                        _walk(value, key_path)
            elif isinstance(obj, list):
                for index, item in enumerate(obj):
                    _walk(item, f"{prefix}[{index}]")

        _walk(raw, "")
        return violations

    def scan_repo(self, repo_root: str | Path) -> List[GateViolation]:
        root = Path(repo_root)
        violations: List[GateViolation] = []
        for section in ("config", "src", "tests", "js"):
            base = root / section
            if not base.exists():
                continue
            for item in sorted(base.rglob("*")):
                if any(part in IGNORED_DIR_NAMES or part.endswith(".egg-info") for part in item.parts):
                    continue
                rel = str(item.relative_to(root))
                violations.extend(self.check_text(item.name, rel, item.name))
                if item.is_file() and item.suffix == ".py":
                    violations.extend(self.scan_python_symbols(item))
                elif item.is_file() and item.suffix == ".json":
                    violations.extend(self.scan_json_keys_and_ids(item))
        return violations


class PureHelperContractGate:
    """Verifies optional Node ESM helper isolation and zero runtime npm dependencies."""

    gate_name = "PureHelperContractGate"

    def __init__(self, grid: NodeGrid) -> None:
        self._grid = grid

    def scan_repo(self, repo_root: str | Path) -> List[GateViolation]:
        root = Path(repo_root)
        violations: List[GateViolation] = []
        for helper_name in ("replay_tape.mjs", "jcs.mjs"):
            helper_path = root / "js" / helper_name
            if not helper_path.is_file():
                violations.append(
                    GateViolation(
                        gate=self.gate_name,
                        path=str(helper_path),
                        symbol=helper_name,
                        detail="Missing required pure JS helper module",
                    )
                )
            else:
                stripped = _strip_js_comments(helper_path.read_text(encoding="utf-8"))
                for token in self._grid.get_list("impure_js_tokens"):
                    if str(token) in stripped:
                        violations.append(
                            GateViolation(
                                gate=self.gate_name,
                                path=str(helper_path),
                                symbol=str(token),
                                detail="Impure runtime reference detected in pure JS helper",
                            )
                        )

        package_json = root / "package.json"
        if not package_json.is_file():
            violations.append(
                GateViolation(
                    gate=self.gate_name,
                    path=str(package_json),
                    symbol="package.json",
                    detail="Missing package.json",
                )
            )
        else:
            pkg = json.loads(package_json.read_text(encoding="utf-8"))
            if pkg.get("type") != "module":
                violations.append(
                    GateViolation(
                        gate=self.gate_name,
                        path=str(package_json),
                        symbol="type",
                        detail="package.json must declare type=module",
                    )
                )
            deps = pkg.get("dependencies", {})
            if isinstance(deps, dict) and deps:
                violations.append(
                    GateViolation(
                        gate=self.gate_name,
                        path=str(package_json),
                        symbol="dependencies",
                        detail="Runtime npm dependencies must remain empty",
                    )
                )
        return violations


class ZeroEmDashGate:
    """Rejects em-dash characters across repository source and documentation files."""

    gate_name = "ZeroEmDashGate"

    def scan_text(self, text: str, path_label: str) -> List[GateViolation]:
        violations: List[GateViolation] = []
        for line_num, line in enumerate(text.splitlines(), start=1):
            if EM_DASH_CHAR in line:
                violations.append(
                    GateViolation(
                        gate=self.gate_name,
                        path=path_label,
                        symbol=f"line:{line_num}",
                        detail="Em-dash character detected",
                    )
                )
        return violations

    def scan_repo(self, repo_root: str | Path) -> List[GateViolation]:
        root = Path(repo_root)
        violations: List[GateViolation] = []
        for item in sorted(root.rglob("*")):
            if not item.is_file():
                continue
            if any(part in IGNORED_DIR_NAMES or part.endswith(".egg-info") for part in item.parts):
                continue
            if item.suffix not in SCANNED_TEXT_SUFFIXES:
                continue
            rel = str(item.relative_to(root))
            violations.extend(self.scan_text(item.read_text(encoding="utf-8"), rel))
        return violations


def run_all_gates(repo_root: str | Path, grid: Optional[NodeGrid] = None) -> Dict[str, Any]:
    """Run AST, domain-agnostic naming, pure-helper, and zero-em-dash gates."""
    root = Path(repo_root).resolve()
    active_grid = grid if grid is not None else load_default_grid()

    ast_gate = ZeroHardcodedValuesAstGate()
    naming_gate = DomainAgnosticNamingGate(active_grid.get_list("forbidden_naming_tokens"))
    helper_gate = PureHelperContractGate(active_grid)
    em_dash_gate = ZeroEmDashGate()

    src_pkg = root / "src" / "replay_diff_kit"
    violations: List[GateViolation] = []
    violations.extend(ast_gate.scan_directory(src_pkg))
    violations.extend(naming_gate.scan_repo(root))
    violations.extend(helper_gate.scan_repo(root))
    violations.extend(em_dash_gate.scan_repo(root))

    return {
        "passed": not violations,
        "violation_count": len(violations),
        "violations": [item.to_dict() for item in violations],
    }
