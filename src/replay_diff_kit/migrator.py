"""Versioned save-state schema migrator with atomic dry-run, backup, and rollback."""

from __future__ import annotations

import copy
import hmac
import json
import os
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from .grid_runtime import NodeGrid, load_default_grid
from .snapshot_diff import diff_snapshots
from .tape import canonical_json_bytes, compute_state_digest, sha256_hex


MigrationStepFn = Callable[[Dict[str, Any], NodeGrid], Dict[str, Any]]


class MigrationError(ValueError):
    """Raised when save-state migration, backup verification, or rollback fails."""


def _is_real_int(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, int)


def _step_v1_to_v2(state: Dict[str, Any], grid: NodeGrid) -> Dict[str, Any]:
    """Normalize legacy flat save envelope (v1) into payload envelope (v2)."""
    versions = grid.get_list("save_schema_versions")
    v_from = int(versions[0])
    v_to = int(versions[1])
    migrated = copy.deepcopy(state)

    if "payload" in migrated and isinstance(migrated["payload"], dict):
        payload = copy.deepcopy(migrated["payload"])
    elif "state" in migrated and isinstance(migrated["state"], dict):
        payload = copy.deepcopy(migrated.pop("state"))
    elif "data" in migrated and isinstance(migrated["data"], dict):
        payload = copy.deepcopy(migrated.pop("data"))
    else:
        reserved = {
            "schema_version",
            "tick",
            "frame_index",
            "step",
            "tick_rate_hz",
            "seed",
            "engine_version",
            "migration_history",
            "metadata",
        }
        payload = {}
        for key in list(migrated.keys()):
            if key not in reserved:
                payload[key] = copy.deepcopy(migrated.pop(key))

    if "tick" not in migrated:
        if "frame_index" in migrated:
            migrated["tick"] = int(migrated.pop("frame_index"))
        elif "step" in migrated:
            migrated["tick"] = int(migrated.pop("step"))
        else:
            migrated["tick"] = 0

    if "tick_rate_hz" not in migrated:
        migrated["tick_rate_hz"] = grid.get_int("default_tick_rate_hz")

    migrated["schema_version"] = v_to
    migrated["payload"] = payload
    migrated["payload_digest"] = sha256_hex(canonical_json_bytes(payload))

    history = list(migrated.get("migration_history", []))
    history.append(
        {
            "from_version": v_from,
            "to_version": v_to,
            "step": f"normalize_envelope_v{v_from}_to_v{v_to}",
        }
    )
    migrated["migration_history"] = history
    return migrated


def _step_v2_to_v3(state: Dict[str, Any], grid: NodeGrid) -> Dict[str, Any]:
    """Seal v2 payload envelope into structured integrity envelope (v3)."""
    versions = grid.get_list("save_schema_versions")
    v_from = int(versions[1])
    v_to = int(versions[-1])
    migrated = copy.deepcopy(state)

    if "payload" not in migrated or not isinstance(migrated["payload"], dict):
        raise MigrationError("v2 save state requires an object payload field")

    tick = migrated.get("tick", 0)
    if not _is_real_int(tick) or tick < 0:
        raise MigrationError(f"Save state tick must be a non-negative integer: {tick}")

    rate = migrated.get("tick_rate_hz", grid.get_int("default_tick_rate_hz"))
    min_rate = grid.get_int("min_tick_rate_hz")
    max_rate = grid.get_int("max_tick_rate_hz")
    if not _is_real_int(rate) or rate < min_rate or rate > max_rate:
        raise MigrationError(f"Save state tick_rate_hz {rate} out of bounds [{min_rate}, {max_rate}]")

    payload = migrated["payload"]
    payload_digest = sha256_hex(canonical_json_bytes(payload))
    recorded_digest = migrated.pop("payload_digest", None)
    if recorded_digest is not None and not hmac.compare_digest(
        str(recorded_digest).lower(), payload_digest.lower()
    ):
        raise MigrationError("v2 payload_digest does not match canonical payload contents")

    hash_algo = grid.get_str("hash_algorithm")
    migrated["schema_version"] = v_to
    migrated["tick"] = int(tick)
    migrated["tick_rate_hz"] = int(rate)
    migrated["integrity"] = {
        "digest_algorithm": grid.get_str("digest_algorithm"),
        "payload_digest": payload_digest,
        "hash_algorithm": hash_algo,
        "state_hash": compute_state_digest(payload, tick=int(tick), grid=grid, algorithm=hash_algo),
    }

    metadata = copy.deepcopy(migrated.get("metadata", {}))
    if not isinstance(metadata, dict):
        raise MigrationError("Save state metadata must be a JSON object")
    lineage = list(metadata.get("lineage", []))
    engine_ver = migrated.get("engine_version")
    if isinstance(engine_ver, str) and engine_ver and engine_ver not in lineage:
        lineage.append(engine_ver)
    metadata["lineage"] = lineage
    migrated["metadata"] = metadata

    history = list(migrated.get("migration_history", []))
    history.append(
        {
            "from_version": v_from,
            "to_version": v_to,
            "step": f"seal_integrity_v{v_from}_to_v{v_to}",
        }
    )
    migrated["migration_history"] = history
    return migrated


def default_migration_steps(grid: Optional[NodeGrid] = None) -> Dict[Tuple[int, int], MigrationStepFn]:
    """Return ordered default pure migration steps (v1 -> v2 -> v3)."""
    active_grid = grid if grid is not None else load_default_grid()
    versions = [int(v) for v in active_grid.get_list("save_schema_versions")]
    v_first = versions[0]
    v_second = versions[1]
    v_third = versions[-1]
    return {
        (v_first, v_second): _step_v1_to_v2,
        (v_second, v_third): _step_v2_to_v3,
    }


def migrate_save_data(
    save_data: Mapping[str, Any],
    target_version: Optional[int] = None,
    grid: Optional[NodeGrid] = None,
    steps: Optional[Mapping[Tuple[int, int], MigrationStepFn]] = None,
) -> Dict[str, Any]:
    """Run ordered pure save-state migrations without mutating caller input."""
    active_grid = grid if grid is not None else load_default_grid()
    if not isinstance(save_data, Mapping):
        raise MigrationError("Save state JSON must be an object")
    if "schema_version" not in save_data or not _is_real_int(save_data["schema_version"]):
        raise MigrationError("Save state requires an integer schema_version field")

    min_v = active_grid.get_int("min_save_schema_version")
    max_v = active_grid.get_int("target_save_schema_version")
    current_v = int(save_data["schema_version"])
    goal_v = max_v if target_version is None else target_version
    if not _is_real_int(goal_v):
        raise MigrationError("target_version must be an integer")
    goal_v = int(goal_v)

    if current_v < min_v or current_v > max_v:
        raise MigrationError(
            f"Unsupported save schema_version {current_v}; expected [{min_v}, {max_v}]"
        )
    if goal_v < min_v or goal_v > max_v:
        raise MigrationError(
            f"Unsupported target schema_version {goal_v}; expected [{min_v}, {max_v}]"
        )
    if goal_v < current_v:
        raise MigrationError(f"Downgrade migration rejected: v{current_v} -> v{goal_v}")

    step_table = default_migration_steps(active_grid) if steps is None else dict(steps)
    before = copy.deepcopy(dict(save_data))
    working = copy.deepcopy(before)
    applied_steps: List[str] = []

    cursor = current_v
    while cursor < goal_v:
        next_v = cursor + 1
        pair = (cursor, next_v)
        if pair not in step_table:
            raise MigrationError(f"Missing migration step for v{cursor} -> v{next_v}")
        try:
            working = step_table[pair](working, active_grid)
        except Exception as exc:
            raise MigrationError(
                f"Migration step v{cursor} -> v{next_v} failed: {exc}"
            ) from exc
        if not isinstance(working, dict) or int(working.get("schema_version", -1)) != next_v:
            raise MigrationError(
                f"Migration step v{cursor} -> v{next_v} did not emit schema_version {next_v}"
            )
        applied_steps.append(f"v{cursor}->v{next_v}")
        cursor = next_v

    diff_report = diff_snapshots(before, working, grid=active_grid)
    return {
        "from_version": current_v,
        "to_version": goal_v,
        "applied_steps": applied_steps,
        "dry_run": True,
        "before_digest": sha256_hex(canonical_json_bytes(before)),
        "after_digest": sha256_hex(canonical_json_bytes(working)),
        "delta_paths": list(diff_report["paths"]),
        "diff_summary": diff_report,
        "state": working,
    }


def _atomic_write_bytes(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def migrate_save_file(
    source_path: str | Path,
    output_path: Optional[str | Path] = None,
    target_version: Optional[int] = None,
    dry_run: bool = True,
    backup_path: Optional[str | Path] = None,
    require_backup: Optional[bool] = None,
    grid: Optional[NodeGrid] = None,
    steps: Optional[Mapping[Tuple[int, int], MigrationStepFn]] = None,
) -> Dict[str, Any]:
    """Migrate a save-state file with atomic dry-run preview, verified backup, and rollback."""
    active_grid = grid if grid is not None else load_default_grid()
    src = Path(source_path)
    if not src.is_file():
        raise MigrationError(f"Save-state source file not found: {src}")

    original_bytes = src.read_bytes()
    original_digest = sha256_hex(original_bytes)
    raw = json.loads(original_bytes.decode("utf-8"))

    preview = migrate_save_data(raw, target_version=target_version, grid=active_grid, steps=steps)
    dest = Path(output_path) if output_path is not None else src
    must_backup = (
        active_grid.get_bool("require_backup_on_migrate")
        if require_backup is None
        else bool(require_backup)
    )

    preview["source_path"] = str(src)
    preview["output_path"] = str(dest)
    preview["backup_path"] = None
    preview["backup_verified"] = False
    preview["rolled_back"] = False

    if dry_run:
        preview["dry_run"] = True
        return preview

    created_backup: Optional[Path] = None
    if must_backup:
        suffix = active_grid.get_str("backup_suffix")
        bk_path = Path(backup_path) if backup_path is not None else Path(f"{src}{suffix}")
        if os.path.lexists(bk_path):
            raise MigrationError(f"Refusing to overwrite existing backup file: {bk_path}")
        _atomic_write_bytes(bk_path, original_bytes)
        bk_digest = sha256_hex(bk_path.read_bytes())
        if not hmac.compare_digest(bk_digest.lower(), original_digest.lower()):
            raise MigrationError("Backup digest mismatch after write")
        created_backup = bk_path
        preview["backup_path"] = str(bk_path)
        preview["backup_verified"] = True

    indent = active_grid.get_int("json_indent_spaces")
    rendered_bytes = (json.dumps(preview["state"], indent=indent, ensure_ascii=False, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    in_place = dest.resolve() == src.resolve()

    try:
        _atomic_write_bytes(dest, rendered_bytes)
        reloaded = json.loads(dest.read_text(encoding="utf-8"))
        if int(reloaded.get("schema_version", -1)) != preview["to_version"]:
            raise MigrationError("Post-write schema_version verification failed")
    except Exception as exc:
        if in_place and created_backup is not None and created_backup.is_file():
            _atomic_write_bytes(src, created_backup.read_bytes())
            preview["rolled_back"] = True
        raise MigrationError(
            f"Save-state write failed (rolled_back={preview['rolled_back']}): {exc}"
        ) from exc

    preview["dry_run"] = False
    return preview
