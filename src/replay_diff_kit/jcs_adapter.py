"""Optional evidence_core adapter for RFC 8785 JCS tape sealing and parity comparison."""

from __future__ import annotations

import importlib
import json
from typing import Any, Dict, Mapping, Optional

from .grid_runtime import NodeGrid, load_default_grid
from .tape import _core_tape_payload, canonical_json_text, sha256_hex

_OPTIONAL_MODULE = "evidence_core"
_MISSING_MSG = (
    "Optional dependency 'evidence-core' is required for exact RFC 8785 JCS operations. "
    "Install evidence-core or add its src directory to PYTHONPATH."
)


def _load_evidence_core() -> Any | None:
    try:
        return importlib.import_module(_OPTIONAL_MODULE)
    except ImportError:
        return None


def is_evidence_core_available() -> bool:
    """Return True when the optional evidence_core package can be imported."""
    return _load_evidence_core() is not None


def _normalize_negative_zero(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, float) and value == 0.0:
        return 0
    if isinstance(value, dict):
        return {k: _normalize_negative_zero(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_normalize_negative_zero(item) for item in value]
    if isinstance(value, tuple):
        return [_normalize_negative_zero(item) for item in value]
    return value


def canonical_json_rfc8785(
    value: Any,
    *,
    require_evidence_core: bool = False,
) -> str:
    """Serialize value using evidence_core RFC 8785 JCS when installed, else stdlib fallback."""
    ec = _load_evidence_core()
    if ec is not None:
        return str(ec.canonicalize(value))
    if require_evidence_core:
        raise RuntimeError(_MISSING_MSG)
    normalized = _normalize_negative_zero(value)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def seal_tape_jcs(
    tape_data: Mapping[str, Any],
    *,
    grid: Optional[NodeGrid] = None,
    algorithm: Optional[str] = None,
    require_evidence_core: bool = False,
) -> Dict[str, Any]:
    """Produce a canonical RFC 8785 JCS seal summary over a tape's core payload."""
    active_grid = grid if grid is not None else load_default_grid()
    alg = active_grid.get_str("digest_algorithm") if algorithm is None else str(algorithm)
    ec = _load_evidence_core()
    if ec is None:
        if require_evidence_core:
            raise RuntimeError(_MISSING_MSG)
        if alg != "sha256":
            raise RuntimeError(
                f"Optional dependency 'evidence-core' is required for digest algorithm {alg!r}."
            )
    core = _core_tape_payload(tape_data)
    if ec is not None:
        canonical_text = str(ec.canonicalize(core))
        canonical_bytes = canonical_text.encode("utf-8")
        canonical_sha = sha256_hex(canonical_bytes)
        tagged_digest = str(ec.digest_bytes(canonical_bytes, algorithm=alg))
        backend = "evidence_core"
    else:
        canonical_text = canonical_json_rfc8785(core, require_evidence_core=False)
        canonical_bytes = canonical_text.encode("utf-8")
        canonical_sha = sha256_hex(canonical_bytes)
        tagged_digest = f"sha256:{canonical_sha}"
        backend = "stdlib_json_fallback"

    return {
        "schema_version": core["schema_version"],
        "backend": backend,
        "rfc8785_exact": ec is not None,
        "algorithm": alg,
        "canonical_text": canonical_text,
        "canonical_sha256": canonical_sha,
        "tagged_digest": tagged_digest,
        "legacy_integrity_digest": tape_data.get("integrity_digest"),
    }


def compare_tape_canonicalization(
    tape_data: Mapping[str, Any],
    *,
    require_evidence_core: bool = False,
) -> Dict[str, Any]:
    """Compare legacy Python sorted-key JSON output against RFC 8785 JCS output for a tape."""
    ec = _load_evidence_core()
    if ec is None and require_evidence_core:
        raise RuntimeError(_MISSING_MSG)
    core = _core_tape_payload(tape_data)
    legacy_text = canonical_json_text(core)
    if ec is not None:
        rfc_text = str(ec.canonicalize(core))
        backend = "evidence_core"
    else:
        rfc_text = canonical_json_rfc8785(core, require_evidence_core=False)
        backend = "stdlib_json_fallback"
    legacy_sha = sha256_hex(legacy_text)
    rfc_sha = sha256_hex(rfc_text)
    return {
        "equal": legacy_text == rfc_text,
        "backend": backend,
        "rfc8785_exact": ec is not None,
        "legacy_text": legacy_text,
        "rfc8785_text": rfc_text,
        "legacy_sha256": legacy_sha,
        "rfc8785_sha256": rfc_sha,
        "diverges_on_key_order_or_number_format": legacy_text != rfc_text,
    }
