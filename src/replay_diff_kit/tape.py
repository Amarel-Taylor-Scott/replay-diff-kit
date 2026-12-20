"""Immutable frame-indexed input tape schema, FNV-1a hashing, and SHA-256 verification."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Mapping, Optional, Sequence, Tuple

from .grid_runtime import NodeGrid, load_default_grid


class TapeValidationError(ValueError):
    """Raised when an input tape or trace fails structural or integrity verification."""


def canonical_json_text(value: Any) -> str:
    """Serialize a JSON-compatible value into deterministic compact canonical text."""
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_json_bytes(value: Any) -> bytes:
    """Serialize a JSON-compatible value into deterministic UTF-8 canonical bytes."""
    return canonical_json_text(value).encode("utf-8")


def sha256_hex(payload: bytes | str) -> str:
    """Compute lowercase hexadecimal SHA-256 digest."""
    raw = payload if isinstance(payload, bytes) else str(payload).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def fnv1a_32_update(seed_state: int, text: str, grid: Optional[NodeGrid] = None) -> int:
    """Update a 32-bit FNV-1a accumulator using grid-configured parameters."""
    active_grid = grid if grid is not None else load_default_grid()
    prime = active_grid.get_int("fnv1a_prime")
    bitmask = active_grid.get_int("fnv1a_bitmask")
    state = int(seed_state) & bitmask
    for byte_val in str(text).encode("utf-8"):
        state ^= byte_val
        state = (state * prime) & bitmask
    return state


def fnv1a_32_hex(text: str, grid: Optional[NodeGrid] = None) -> str:
    """Compute lowercase hexadecimal 32-bit FNV-1a hash."""
    active_grid = grid if grid is not None else load_default_grid()
    offset = active_grid.get_int("fnv1a_offset_basis")
    width = active_grid.get_int("fnv1a_hex_width")
    digest = fnv1a_32_update(offset, text, active_grid)
    return format(digest, f"0{width}x")


def fnv1a_dual64_hex(text: str, tick: int, grid: Optional[NodeGrid] = None) -> str:
    """Compute dual-lane 32-bit FNV-1a digest matching 3D kernel state hashing."""
    active_grid = grid if grid is not None else load_default_grid()
    offset = active_grid.get_int("fnv1a_offset_basis")
    dual_seed = active_grid.get_int("fnv1a_dual_seed")
    width = active_grid.get_int("fnv1a_hex_width")
    lane_a = fnv1a_32_update(offset, text, active_grid)
    lane_b = fnv1a_32_update(dual_seed, f"{text}|{int(tick)}", active_grid)
    return f"{format(lane_a, f'0{width}x')}{format(lane_b, f'0{width}x')}"


def fnv1a_tokens_hex(tokens: Sequence[Any], grid: Optional[NodeGrid] = None) -> str:
    """Hash a token sequence separated by pipe delimiters matching 2D kernel hashing."""
    active_grid = grid if grid is not None else load_default_grid()
    state = active_grid.get_int("fnv1a_offset_basis")
    width = active_grid.get_int("fnv1a_hex_width")
    for token in tokens:
        state = fnv1a_32_update(state, str(token), active_grid)
        state = fnv1a_32_update(state, "|", active_grid)
    return format(state, f"0{width}x")


def compute_state_digest(
    state: Any,
    tick: int = 0,
    grid: Optional[NodeGrid] = None,
    algorithm: Optional[str] = None,
) -> str:
    """Compute a deterministic state digest using the configured hash algorithm."""
    active_grid = grid if grid is not None else load_default_grid()
    selected = algorithm if algorithm is not None else active_grid.get_str("hash_algorithm")
    canonical = state if isinstance(state, str) else canonical_json_text(state)
    if selected == "fnv1a_32":
        return fnv1a_32_hex(canonical, active_grid)
    if selected == "fnv1a_dual64":
        return fnv1a_dual64_hex(canonical, tick, active_grid)
    raise TapeValidationError(f"Unsupported hash algorithm: {selected}")


def _is_real_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int)


def _core_tape_payload(tape_data: Mapping[str, Any]) -> Dict[str, Any]:
    core: Dict[str, Any] = {
        "schema_version": tape_data["schema_version"],
        "seed": tape_data["seed"],
        "engine_version": tape_data["engine_version"],
        "tick_rate_hz": tape_data["tick_rate_hz"],
        "frames": tape_data["frames"],
    }
    if "metadata" in tape_data:
        core["metadata"] = tape_data["metadata"]
    return core


def compute_tape_digest(tape_data: Mapping[str, Any], grid: Optional[NodeGrid] = None) -> str:
    """Compute SHA-256 integrity digest over canonical tape core fields."""
    active_grid = grid if grid is not None else load_default_grid()
    algorithm = active_grid.get_str("digest_algorithm")
    if algorithm != "sha256":
        raise TapeValidationError(f"Unsupported tape digest algorithm: {algorithm}")
    return sha256_hex(canonical_json_bytes(_core_tape_payload(tape_data)))


def _normalize_frame(frame: Any, previous_tick: Optional[int]) -> Dict[str, Any]:
    if not isinstance(frame, Mapping):
        raise TapeValidationError("Each tape frame must be a JSON object")
    if "tick" not in frame or not _is_real_int(frame["tick"]):
        raise TapeValidationError("Each tape frame requires an integer tick")
    tick = int(frame["tick"])
    if tick < 0:
        raise TapeValidationError(f"Frame tick must be non-negative: {tick}")
    if previous_tick is not None and tick <= previous_tick:
        raise TapeValidationError(
            f"Frame ticks must be strictly increasing: {tick} after {previous_tick}"
        )
    if "input" not in frame or not isinstance(frame["input"], Mapping):
        raise TapeValidationError(f"Frame at tick {tick} requires an input object")
    normalized: Dict[str, Any] = {
        "tick": tick,
        "input": copy.deepcopy(dict(frame["input"])),
    }
    if "digest" in frame and frame["digest"] is not None:
        if not isinstance(frame["digest"], str) or not frame["digest"]:
            raise TapeValidationError(f"Frame at tick {tick} has invalid digest")
        normalized["digest"] = frame["digest"]
    if "snapshot" in frame and frame["snapshot"] is not None:
        if not isinstance(frame["snapshot"], Mapping):
            raise TapeValidationError(f"Frame at tick {tick} snapshot must be an object")
        normalized["snapshot"] = copy.deepcopy(dict(frame["snapshot"]))
    return normalized


@dataclass(frozen=True)
class InputTape:
    """Immutable validated frame-indexed input tape."""

    schema_version: int
    seed: int
    engine_version: str
    tick_rate_hz: int
    frames: Tuple[Dict[str, Any], ...]
    integrity_digest: str
    metadata: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        payload: Dict[str, Any] = {
            "schema_version": self.schema_version,
            "seed": self.seed,
            "engine_version": self.engine_version,
            "tick_rate_hz": self.tick_rate_hz,
            "frames": [copy.deepcopy(frame) for frame in self.frames],
            "integrity_digest": self.integrity_digest,
        }
        if self.metadata:
            payload["metadata"] = copy.deepcopy(self.metadata)
        return payload

    def iter_chunks(self, chunk_size: int) -> Iterator[List[Dict[str, Any]]]:
        if not _is_real_int(chunk_size) or chunk_size <= 0:
            raise TapeValidationError("Chunk size must be a positive integer")
        total = len(self.frames)
        cursor = 0
        while cursor < total:
            end = cursor + chunk_size
            yield [copy.deepcopy(frame) for frame in self.frames[cursor:end]]
            cursor = end

    @classmethod
    def from_dict(
        cls,
        raw: Mapping[str, Any],
        grid: Optional[NodeGrid] = None,
    ) -> "InputTape":
        validate_tape(raw, grid=grid)
        meta = copy.deepcopy(dict(raw.get("metadata", {}))) if "metadata" in raw else {}
        return cls(
            schema_version=int(raw["schema_version"]),
            seed=int(raw["seed"]),
            engine_version=str(raw["engine_version"]),
            tick_rate_hz=int(raw["tick_rate_hz"]),
            frames=tuple(copy.deepcopy(dict(frame)) for frame in raw["frames"]),
            integrity_digest=str(raw["integrity_digest"]),
            metadata=meta,
        )


def build_tape(
    seed: int,
    engine_version: str,
    frames: Sequence[Mapping[str, Any]],
    tick_rate_hz: Optional[int] = None,
    metadata: Optional[Mapping[str, Any]] = None,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Build and integrity-seal a canonical frame-indexed input tape dictionary."""
    active_grid = grid if grid is not None else load_default_grid()
    if not _is_real_int(seed):
        raise TapeValidationError("Tape seed must be an integer")
    if not isinstance(engine_version, str) or not engine_version.strip():
        raise TapeValidationError("Tape engine_version must be a non-empty string")
    rate = active_grid.get_int("default_tick_rate_hz") if tick_rate_hz is None else tick_rate_hz
    if not _is_real_int(rate):
        raise TapeValidationError("Tape tick_rate_hz must be an integer")
    min_rate = active_grid.get_int("min_tick_rate_hz")
    max_rate = active_grid.get_int("max_tick_rate_hz")
    if rate < min_rate or rate > max_rate:
        raise TapeValidationError(f"tick_rate_hz {rate} out of bounds [{min_rate}, {max_rate}]")

    max_frames = active_grid.get_int("max_tape_frames")
    if len(frames) > max_frames:
        raise TapeValidationError(f"Frame count {len(frames)} exceeds max_tape_frames {max_frames}")

    normalized_frames: List[Dict[str, Any]] = []
    previous_tick: Optional[int] = None
    for frame in frames:
        clean_frame = _normalize_frame(frame, previous_tick)
        normalized_frames.append(clean_frame)
        previous_tick = clean_frame["tick"]

    tape_dict: Dict[str, Any] = {
        "schema_version": active_grid.get_int("tape_schema_version"),
        "seed": int(seed),
        "engine_version": engine_version.strip(),
        "tick_rate_hz": int(rate),
        "frames": normalized_frames,
    }
    if metadata is not None:
        if not isinstance(metadata, Mapping):
            raise TapeValidationError("Tape metadata must be a JSON object")
        tape_dict["metadata"] = copy.deepcopy(dict(metadata))

    digest = compute_tape_digest(tape_dict, grid=active_grid)
    tape_dict["integrity_digest"] = digest
    byte_size = len(canonical_json_bytes(tape_dict))
    max_bytes = active_grid.get_int("max_tape_bytes")
    if byte_size > max_bytes:
        raise TapeValidationError(f"Tape byte size {byte_size} exceeds max_tape_bytes {max_bytes}")
    return tape_dict


def validate_tape(
    tape_data: Any,
    grid: Optional[NodeGrid] = None,
) -> Dict[str, Any]:
    """Validate tape schema, ordering, bounds, and SHA-256 integrity digest."""
    active_grid = grid if grid is not None else load_default_grid()
    if not isinstance(tape_data, Mapping):
        raise TapeValidationError("Tape JSON must be an object")

    required_keys = (
        "schema_version",
        "seed",
        "engine_version",
        "tick_rate_hz",
        "frames",
        "integrity_digest",
    )
    for key in required_keys:
        if key not in tape_data:
            raise TapeValidationError(f"Missing required tape field: {key}")

    expected_schema = active_grid.get_int("tape_schema_version")
    if not _is_real_int(tape_data["schema_version"]) or int(tape_data["schema_version"]) != expected_schema:
        raise TapeValidationError(
            f"Unsupported tape schema_version: {tape_data['schema_version']} (expected {expected_schema})"
        )
    if not _is_real_int(tape_data["seed"]):
        raise TapeValidationError("Tape seed must be an integer")
    engine_version = tape_data["engine_version"]
    if not isinstance(engine_version, str) or not engine_version.strip():
        raise TapeValidationError("Tape engine_version must be a non-empty string")

    rate = tape_data["tick_rate_hz"]
    min_rate = active_grid.get_int("min_tick_rate_hz")
    max_rate = active_grid.get_int("max_tick_rate_hz")
    if not _is_real_int(rate) or rate < min_rate or rate > max_rate:
        raise TapeValidationError(f"tick_rate_hz {rate} out of bounds [{min_rate}, {max_rate}]")

    frames = tape_data["frames"]
    if not isinstance(frames, list):
        raise TapeValidationError("Tape frames must be a list")
    max_frames = active_grid.get_int("max_tape_frames")
    if len(frames) > max_frames:
        raise TapeValidationError(f"Frame count {len(frames)} exceeds max_tape_frames {max_frames}")

    if "metadata" in tape_data and not isinstance(tape_data["metadata"], Mapping):
        raise TapeValidationError("Tape metadata must be a JSON object")

    previous_tick: Optional[int] = None
    first_tick: Optional[int] = None
    last_tick: Optional[int] = None
    for frame in frames:
        clean_frame = _normalize_frame(frame, previous_tick)
        tick = clean_frame["tick"]
        if first_tick is None:
            first_tick = tick
        last_tick = tick
        previous_tick = tick

    byte_size = len(canonical_json_bytes(tape_data))
    max_bytes = active_grid.get_int("max_tape_bytes")
    if byte_size > max_bytes:
        raise TapeValidationError(f"Tape byte size {byte_size} exceeds max_tape_bytes {max_bytes}")

    recorded_digest = tape_data["integrity_digest"]
    if not isinstance(recorded_digest, str) or not recorded_digest:
        raise TapeValidationError("Tape integrity_digest must be a non-empty string")
    expected_digest = compute_tape_digest(tape_data, grid=active_grid)
    if not hmac.compare_digest(recorded_digest.lower(), expected_digest.lower()):
        raise TapeValidationError(
            f"Tape integrity digest mismatch: recorded={recorded_digest} expected={expected_digest}"
        )

    chunk_size = active_grid.get_int("chunk_frame_count")
    frame_count = len(frames)
    chunk_count = 0 if frame_count == 0 else ((frame_count - 1) // chunk_size) + 1
    preview_chars = active_grid.get_int("digest_preview_chars")

    return {
        "valid": True,
        "schema_version": expected_schema,
        "seed": int(tape_data["seed"]),
        "engine_version": engine_version,
        "tick_rate_hz": int(rate),
        "frame_count": frame_count,
        "first_tick": first_tick,
        "last_tick": last_tick,
        "chunk_count": chunk_count,
        "byte_size": byte_size,
        "integrity_digest": expected_digest,
        "digest_preview": expected_digest[:preview_chars],
    }


def _atomic_write_json(path: Path, data: Any, indent: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    rendered = json.dumps(data, indent=indent, ensure_ascii=False, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def save_tape(path: str | Path, tape_data: Mapping[str, Any], grid: Optional[NodeGrid] = None) -> Path:
    """Validate and atomically write an input tape JSON file."""
    active_grid = grid if grid is not None else load_default_grid()
    validate_tape(tape_data, grid=active_grid)
    target = Path(path)
    _atomic_write_json(target, dict(tape_data), active_grid.get_int("json_indent_spaces"))
    return target


def load_tape(path: str | Path, grid: Optional[NodeGrid] = None) -> Dict[str, Any]:
    """Load and validate an input tape JSON file."""
    target = Path(path)
    raw = json.loads(target.read_text(encoding="utf-8"))
    validate_tape(raw, grid=grid)
    return raw


def _extract_entry_tick(entry: Mapping[str, Any]) -> int:
    for key in ("tick", "frame"):
        if key in entry and _is_real_int(entry[key]):
            return int(entry[key])
    raise TapeValidationError("Trace entry missing integer tick or frame field")


def _extract_entry_digest(entry: Mapping[str, Any]) -> str:
    for key in ("digest", "stateHash", "hash", "state_hash"):
        if key in entry and isinstance(entry[key], str) and entry[key]:
            return entry[key]
    raise TapeValidationError("Trace entry missing digest/stateHash/hash string field")


def extract_trace_bundle(raw: Any) -> Tuple[Dict[int, str], Dict[int, Any]]:
    """Extract normalized tick->digest and optional tick->snapshot maps from common trace shapes."""
    digests: Dict[int, str] = {}
    snapshots: Dict[int, Any] = {}

    if isinstance(raw, list):
        for entry in raw:
            if not isinstance(entry, Mapping):
                raise TapeValidationError("Trace list entries must be JSON objects")
            tick = _extract_entry_tick(entry)
            digests[tick] = _extract_entry_digest(entry)
            if "snapshot" in entry:
                snapshots[tick] = copy.deepcopy(entry["snapshot"])
            elif "state" in entry:
                snapshots[tick] = copy.deepcopy(entry["state"])
        return digests, snapshots

    if not isinstance(raw, Mapping):
        raise TapeValidationError("Trace input must be a JSON object or list")

    if "tick_digests" in raw and isinstance(raw["tick_digests"], Mapping):
        for raw_tick, raw_digest in raw["tick_digests"].items():
            digests[int(raw_tick)] = str(raw_digest)
        if "snapshots" in raw and isinstance(raw["snapshots"], Mapping):
            for raw_tick, snap in raw["snapshots"].items():
                snapshots[int(raw_tick)] = copy.deepcopy(snap)
        return digests, snapshots

    if "frames" in raw and isinstance(raw["frames"], list):
        for entry in raw["frames"]:
            if not isinstance(entry, Mapping):
                raise TapeValidationError("Trace frames must be JSON objects")
            tick = _extract_entry_tick(entry)
            digests[tick] = _extract_entry_digest(entry)
            if "snapshot" in entry:
                snapshots[tick] = copy.deepcopy(entry["snapshot"])
            elif "state" in entry:
                snapshots[tick] = copy.deepcopy(entry["state"])
        return digests, snapshots

    if "trace" in raw and isinstance(raw["trace"], list):
        return extract_trace_bundle(raw["trace"])

    for key, value in raw.items():
        if isinstance(value, str):
            try:
                tick = int(key)
            except (TypeError, ValueError) as exc:
                raise TapeValidationError(f"Non-integer tick key in trace map: {key}") from exc
            digests[tick] = value
        else:
            raise TapeValidationError(f"Unsupported trace map value for key {key}")
    return digests, snapshots
