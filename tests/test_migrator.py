"""Tests for versioned save-state schema migrator, dry-run, backup, and rollback."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from replay_diff_kit.grid_runtime import load_default_grid
from replay_diff_kit.migrator import (
    MigrationError,
    default_migration_steps,
    migrate_save_data,
    migrate_save_file,
)


def _sample_v1() -> dict:
    return {
        "schema_version": 1,
        "engine_version": "kernel-0.1.0",
        "frame_index": 24,
        "seed": 1337,
        "state": {"actor": {"x": 4.0, "y": 8.0}, "flags": ["ready"]},
    }


def test_ordered_v1_to_v2_to_v3_migration_is_pure() -> None:
    original = _sample_v1()
    snapshot_before = json.dumps(original, sort_keys=True)
    result = migrate_save_data(original)
    assert json.dumps(original, sort_keys=True) == snapshot_before
    assert result["from_version"] == 1
    assert result["to_version"] == 3
    assert result["applied_steps"] == ["v1->v2", "v2->v3"]
    migrated = result["state"]
    assert migrated["schema_version"] == 3
    assert migrated["tick"] == 24
    assert migrated["tick_rate_hz"] == 60
    assert migrated["payload"] == {"actor": {"x": 4.0, "y": 8.0}, "flags": ["ready"]}
    assert "payload_digest" in migrated["integrity"]
    assert "state_hash" in migrated["integrity"]
    assert migrated["metadata"]["lineage"] == ["kernel-0.1.0"]
    assert len(migrated["migration_history"]) == 2


def test_downgrade_and_unsupported_versions_rejected() -> None:
    v3 = migrate_save_data(_sample_v1())["state"]
    with pytest.raises(MigrationError, match="Downgrade"):
        migrate_save_data(v3, target_version=1)
    with pytest.raises(MigrationError, match="Unsupported save schema_version"):
        migrate_save_data({"schema_version": 99})


def test_dry_run_leaves_disk_untouched(tmp_path: Path) -> None:
    src = tmp_path / "save_v1.json"
    raw = json.dumps(_sample_v1(), indent=2)
    src.write_text(raw, encoding="utf-8")

    preview = migrate_save_file(src, dry_run=True)
    assert preview["dry_run"] is True
    assert preview["backup_path"] is None
    assert src.read_text(encoding="utf-8") == raw
    assert list(tmp_path.iterdir()) == [src]


def test_apply_creates_verified_backup_and_writes_atomically(tmp_path: Path) -> None:
    src = tmp_path / "save_v1.json"
    original_text = json.dumps(_sample_v1(), indent=2)
    src.write_text(original_text, encoding="utf-8")

    applied = migrate_save_file(src, dry_run=False)
    assert applied["dry_run"] is False
    assert applied["backup_verified"] is True
    backup_path = Path(applied["backup_path"])
    assert backup_path.is_file()
    assert backup_path.read_text(encoding="utf-8") == original_text
    migrated = json.loads(src.read_text(encoding="utf-8"))
    assert migrated["schema_version"] == 3


def test_rollback_safe_on_step_failure_and_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "save_v1.json"
    original_text = json.dumps(_sample_v1(), indent=2)
    src.write_text(original_text, encoding="utf-8")

    grid = load_default_grid()
    broken_steps = default_migration_steps(grid)

    def _fail_step(state: dict, _grid: object) -> dict:
        raise RuntimeError("injected migration failure")

    broken_steps[(2, 3)] = _fail_step
    with pytest.raises(MigrationError, match="v2 -> v3 failed"):
        migrate_save_file(src, dry_run=False, steps=broken_steps, grid=grid)
    assert src.read_text(encoding="utf-8") == original_text
    assert list(tmp_path.iterdir()) == [src]

    import replay_diff_kit.migrator as migrator_mod

    orig_replace = migrator_mod.os.replace
    calls = {"count": 0}

    def _flaky_replace(src_tmp: object, dst: object) -> None:
        calls["count"] += 1
        if calls["count"] == 2:
            raise OSError("simulated disk error")
        orig_replace(src_tmp, dst)

    monkeypatch.setattr(migrator_mod.os, "replace", _flaky_replace)
    with pytest.raises(MigrationError, match="rolled_back=True"):
        migrate_save_file(src, dry_run=False, grid=grid)
    assert src.read_text(encoding="utf-8") == original_text
    leftover_tmps = [p for p in tmp_path.iterdir() if p.suffix == ".tmp"]
    assert leftover_tmps == []


def test_refuses_to_overwrite_existing_backup(tmp_path: Path) -> None:
    src = tmp_path / "save_v1.json"
    src.write_text(json.dumps(_sample_v1(), indent=2), encoding="utf-8")
    bak = tmp_path / "save_v1.json.bak"
    bak.write_text("original_immutable_backup", encoding="utf-8")
    with pytest.raises(MigrationError, match="Refusing to overwrite existing backup"):
        migrate_save_file(src, dry_run=False)
    assert bak.read_text(encoding="utf-8") == "original_immutable_backup"
