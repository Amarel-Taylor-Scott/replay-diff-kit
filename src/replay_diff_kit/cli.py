"""Command-line interface for replay-diff-kit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, List, Optional

from .bisector import BisectError, bisect_traces
from .computer_use_tape import (
    ComputerUseTapeError,
    bisect_computer_use_confidence_drift,
    load_computer_use_tape_jsonl,
    verify_computer_use_tape_chain,
)
from .delta_patch import DeltaPatchError, apply_delta_patch, build_reversible_delta, invert_delta_patch
from .grid_runtime import GridValidationError, NodeGrid, load_default_grid
from .jcs_canonical import (
    JcsCanonicalizationError,
    canonicalize_jcs,
    compute_jcs_digest,
    strip_volatile_paths,
)
from .migrator import MigrationError, migrate_save_file
from .snapshot_diff import SnapshotDiffError, diff_snapshots
from .tape import TapeValidationError, validate_tape
from .trace_importer import TraceImportError, spans_to_tape


def _emit_json(payload: Any, grid: NodeGrid, stream: Any = None) -> None:
    target = sys.stdout if stream is None else stream
    indent = grid.get_int("json_indent_spaces")
    target.write(json.dumps(payload, indent=indent, ensure_ascii=False, sort_keys=True) + "\n")


def _load_json_file(path_str: str) -> Any:
    return json.loads(Path(path_str).read_text(encoding="utf-8"))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="replay-diff-kit",
        description="Deterministic replay tape validator, divergence bisector, snapshot diff viewer, and save-state migrator.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_cmd = subparsers.add_parser("validate-tape", help="Validate an input tape schema and SHA-256 digest.")
    validate_cmd.add_argument("tape_path", help="Path to input tape JSON file.")
    validate_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    diff_cmd = subparsers.add_parser("diff-snapshots", help="Compute deterministic JSON leaf deltas between two snapshots.")
    diff_cmd.add_argument("left_path", help="Baseline snapshot JSON path.")
    diff_cmd.add_argument("right_path", help="Candidate snapshot JSON path.")
    diff_cmd.add_argument("--epsilon", type=float, default=None, help="Optional numeric tolerance override.")
    diff_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    bisect_cmd = subparsers.add_parser("bisect", help="Binary-search two tick->digest traces to locate the first divergent tick.")
    bisect_cmd.add_argument("baseline_path", help="Baseline trace JSON path.")
    bisect_cmd.add_argument("candidate_path", help="Candidate trace JSON path.")
    bisect_cmd.add_argument("--baseline-snapshots", dest="base_snaps", default=None, help="Optional baseline tick->snapshot JSON path.")
    bisect_cmd.add_argument("--candidate-snapshots", dest="cand_snaps", default=None, help="Optional candidate tick->snapshot JSON path.")
    bisect_cmd.add_argument("--fail-on-divergence", action="store_true", help="Exit with mismatch code when divergence is found.")
    bisect_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    migrate_cmd = subparsers.add_parser("migrate-save", help="Preview or apply ordered v1->v2->v3 save-state schema migrations.")
    migrate_cmd.add_argument("source_path", help="Source save-state JSON path.")
    migrate_cmd.add_argument("--output", dest="output_path", default=None, help="Optional output save-state JSON path.")
    migrate_cmd.add_argument("--to-version", dest="target_version", type=int, default=None, help="Target save schema version.")
    migrate_cmd.add_argument("--apply", action="store_true", help="Write migrated file atomically (default is dry-run preview).")
    migrate_cmd.add_argument("--backup", dest="backup_path", default=None, help="Explicit backup file path.")
    migrate_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    status_cmd = subparsers.add_parser("grid-status", help="Inspect the active Configuration Settings Grid and ledger state.")
    status_cmd.add_argument("--regime", default=None, help="Optional regime name to inspect.")
    status_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    jcs_cmd = subparsers.add_parser("canonicalize-jcs", help="Emit RFC 8785 JCS canonical JSON and SHA-256 digest with optional volatile-path exclusions.")
    jcs_cmd.add_argument("input_path", help="Input JSON document path.")
    jcs_cmd.add_argument("--exclude-path", dest="exclude_paths", action="append", default=None, help="Volatile path to strip (repeatable, e.g. $.frames[*].wall_clock_ms).")
    jcs_cmd.add_argument("--use-default-exclusions", action="store_true", help="Strip the grid default_volatile_paths before canonicalization.")
    jcs_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    bdelta_cmd = subparsers.add_parser("build-delta", help="Compile a reversible RFC 8785 JCS-preconditioned JSON Delta patch.")
    bdelta_cmd.add_argument("before_path", help="Baseline JSON document path.")
    bdelta_cmd.add_argument("after_path", help="Target JSON document path.")
    bdelta_cmd.add_argument("--invert", action="store_true", help="Emit the algebraic inverse patch (after -> before).")
    bdelta_cmd.add_argument("--output", dest="output_path", default=None, help="Optional output patch JSON path.")
    bdelta_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    adelta_cmd = subparsers.add_parser("apply-delta", help="Apply or invert-and-apply a reversible JSON Delta patch fail-closed.")
    adelta_cmd.add_argument("document_path", help="Source JSON document path.")
    adelta_cmd.add_argument("patch_path", help="Reversible delta patch JSON path.")
    adelta_cmd.add_argument("--invert", action="store_true", help="Invert patch algebraically before applying.")
    adelta_cmd.add_argument("--output", dest="output_path", default=None, help="Optional output JSON document path.")
    adelta_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    import_cmd = subparsers.add_parser("import-span-trace", help="Convert OpenTelemetry / OTLP span traces into a SHA-256-sealed InputTape.")
    import_cmd.add_argument("trace_path", help="OpenTelemetry / OTLP span JSON file path.")
    import_cmd.add_argument("--seed", type=int, default=None, help="Optional integer seed override.")
    import_cmd.add_argument("--engine-version", dest="engine_version", default=None, help="Optional engine version string.")
    import_cmd.add_argument("--tick-rate-hz", dest="tick_rate_hz", type=int, default=None, help="Optional tick rate Hz override.")
    import_cmd.add_argument("--output", dest="output_path", default=None, help="Optional output sealed tape JSON path.")
    import_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    vcu_cmd = subparsers.add_parser(
        "verify-cu-tape",
        help="Verify a Computer-Use computer_use_tape.jsonl RFC 8785 JCS hash chain and 0-100 confidence posture.",
    )
    vcu_cmd.add_argument("tape_path", help="Path to computer_use_tape.jsonl file.")
    vcu_cmd.add_argument("--usable-floor", dest="usable_floor", type=float, default=None, help="Usable confidence floor (0-100).")
    vcu_cmd.add_argument("--fail-on-below-floor", action="store_true", help="Exit with mismatch code if any step falls below floor.")
    vcu_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    bcu_cmd = subparsers.add_parser(
        "bisect-cu-drift",
        help="Binary-search two Computer-Use JCS tapes to pinpoint the first stage with 0-100 confidence drift.",
    )
    bcu_cmd.add_argument("baseline_path", help="Baseline computer_use_tape.jsonl path.")
    bcu_cmd.add_argument("candidate_path", help="Candidate computer_use_tape.jsonl path.")
    bcu_cmd.add_argument("--drift-threshold", dest="drift_threshold", type=float, default=None, help="Max allowed 0-100 confidence drop.")
    bcu_cmd.add_argument("--usable-floor", dest="usable_floor", type=float, default=None, help="Usable confidence floor (0-100).")
    bcu_cmd.add_argument("--fail-on-drift", action="store_true", help="Exit with mismatch code when stage drift is detected.")
    bcu_cmd.add_argument("--grid", dest="grid_path", default=None, help="Optional override grid JSON path.")

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    grid = load_default_grid(args.grid_path)
    ok_code = grid.get_int("exit_code_ok")
    err_code = grid.get_int("exit_code_error")
    mismatch_code = grid.get_int("exit_code_mismatch")

    try:
        if args.command == "grid-status":
            selected = grid.select_regime(args.regime) if args.regime else grid
            _emit_json(selected.status_summary(), selected)
            return ok_code

        if args.command == "canonicalize-jcs":
            raw = _load_json_file(args.input_path)
            if args.exclude_paths:
                cleaned = strip_volatile_paths(raw, args.exclude_paths, grid=grid)
                applied_paths = list(args.exclude_paths)
            elif args.use_default_exclusions:
                applied_paths = [str(p) for p in grid.get_list("default_volatile_paths")]
                cleaned = strip_volatile_paths(raw, applied_paths, grid=grid)
            else:
                applied_paths = []
                cleaned = raw
            canonical_text = canonicalize_jcs(cleaned, grid=grid)
            digest = compute_jcs_digest(cleaned, grid=grid)
            _emit_json(
                {
                    "canonical_jcs": canonical_text,
                    "excluded_paths": applied_paths,
                    "sha256": digest,
                },
                grid,
            )
            return ok_code

        if args.command == "validate-tape":
            raw = _load_json_file(args.tape_path)
            report = validate_tape(raw, grid=grid)
            _emit_json(report, grid)
            return ok_code

        if args.command == "diff-snapshots":
            left = _load_json_file(args.left_path)
            right = _load_json_file(args.right_path)
            report = diff_snapshots(left, right, grid=grid, epsilon=args.epsilon)
            _emit_json(report, grid)
            return ok_code

        if args.command == "bisect":
            base_trace = _load_json_file(args.baseline_path)
            cand_trace = _load_json_file(args.candidate_path)
            base_snaps = _load_json_file(args.base_snaps) if args.base_snaps else None
            cand_snaps = _load_json_file(args.cand_snaps) if args.cand_snaps else None
            report = bisect_traces(
                base_trace,
                cand_trace,
                baseline_snapshots=base_snaps,
                candidate_snapshots=cand_snaps,
                grid=grid,
            )
            _emit_json(report, grid)
            if args.fail_on_divergence and report["diverged"]:
                return mismatch_code
            return ok_code

        if args.command == "migrate-save":
            report = migrate_save_file(
                args.source_path,
                output_path=args.output_path,
                target_version=args.target_version,
                dry_run=not args.apply,
                backup_path=args.backup_path,
                grid=grid,
            )
            _emit_json(report, grid)
            return ok_code

        if args.command == "build-delta":
            before_doc = _load_json_file(args.before_path)
            after_doc = _load_json_file(args.after_path)
            patch = build_reversible_delta(before_doc, after_doc, grid=grid)
            if args.invert:
                patch = invert_delta_patch(patch, grid=grid)
            if args.output_path:
                indent = grid.get_int("json_indent_spaces")
                Path(args.output_path).write_text(
                    json.dumps(patch, indent=indent, ensure_ascii=False, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            _emit_json(patch, grid)
            return ok_code

        if args.command == "apply-delta":
            doc = _load_json_file(args.document_path)
            patch = _load_json_file(args.patch_path)
            result = apply_delta_patch(doc, patch, invert=args.invert, grid=grid)
            if args.output_path:
                indent = grid.get_int("json_indent_spaces")
                Path(args.output_path).write_text(
                    json.dumps(result, indent=indent, ensure_ascii=False, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            _emit_json(result, grid)
            return ok_code

        if args.command == "import-span-trace":
            trace_raw = _load_json_file(args.trace_path)
            tape = spans_to_tape(
                trace_raw,
                seed=args.seed,
                engine_version=args.engine_version,
                tick_rate_hz=args.tick_rate_hz,
                grid=grid,
            )
            tape_dict = tape.to_dict()
            if args.output_path:
                indent = grid.get_int("json_indent_spaces")
                Path(args.output_path).write_text(
                    json.dumps(tape_dict, indent=indent, ensure_ascii=False, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
            _emit_json(tape_dict, grid)
            return ok_code

        if args.command == "verify-cu-tape":
            steps = load_computer_use_tape_jsonl(Path(args.tape_path), grid=grid)
            report = verify_computer_use_tape_chain(
                steps,
                usable_floor_override=args.usable_floor,
                grid=grid,
            )
            _emit_json(report, grid)
            if not report["chain_valid"]:
                return mismatch_code
            if args.fail_on_below_floor and report["analog_confidence_summary"]["below_floor_step_count"] > 0:
                return mismatch_code
            return ok_code

        if args.command == "bisect-cu-drift":
            base_steps = load_computer_use_tape_jsonl(Path(args.baseline_path), grid=grid)
            cand_steps = load_computer_use_tape_jsonl(Path(args.candidate_path), grid=grid)
            report = bisect_computer_use_confidence_drift(
                base_steps,
                cand_steps,
                drift_threshold_0_100=args.drift_threshold,
                usable_floor_override=args.usable_floor,
                grid=grid,
            )
            _emit_json(report, grid)
            if args.fail_on_drift and (report["drift_detected"] or not report["candidate_chain_valid"]):
                return mismatch_code
            return ok_code

    except TapeValidationError as exc:
        _emit_json({"valid": False, "error": str(exc)}, grid)
        return mismatch_code
    except (BisectError, ComputerUseTapeError, DeltaPatchError, JcsCanonicalizationError, SnapshotDiffError, MigrationError, TraceImportError, GridValidationError, FileNotFoundError, json.JSONDecodeError) as exc:
        _emit_json({"ok": False, "error": str(exc)}, grid, stream=sys.stderr)
        return err_code

    return err_code


if __name__ == "__main__":
    raise SystemExit(main())
