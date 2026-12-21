---
name: replay-diff-kit
description: Pure-stdlib deterministic simulation replay debugger, binary-search FNV-1a divergence bisector, RFC 8785 JCS computer_use_tape.jsonl verifier, 0-100% stage confidence drift bisector, JSON snapshot delta viewer, and save-state migrator.
---

# replay-diff-kit

Validate SHA-256-sealed input tapes, bisect FNV-1a tick-to-digest traces (`canvas2d-loop-kit` and `webgl3d-sandbox-kit`), diff JSON snapshots deterministically, and migrate save states (`v1 -> v2 -> v3`) with dry-run defaults.

## Guardrails
- Never mutate save files without explicit `--apply` and a verified `.bak` backup copy; dry-run preview is the default.
- Verify sealed tape `integrity_digest` values in constant time and keep `js/replay_tape.mjs` free of DOM, clock, random, and network APIs.
- Resolve FNV-1a parameters, diff limits, schema versions, backup settings, and exit codes (`0` ok, `1` error, `2` mismatch) from `config/replay_grid.json`.
- Enforce `ZeroHardcodedValuesAstGate`, `DomainAgnosticNamingGate`, `PureHelperContractGate`, and `ZeroEmDashGate`.

## Workflow
1. Install editable (optional): `python3 -m pip install --no-deps --no-build-isolation -e .`.
2. Inspect grid config or validate a tape: `replay-diff-kit grid-status` (or `--regime strict_precision`) and `replay-diff-kit validate-tape path/to/tape.json`.
3. Diff snapshots deterministically: `replay-diff-kit diff-snapshots left.json right.json --epsilon 0.000001`.
4. Bisect divergent traces: `replay-diff-kit bisect baseline_trace.json candidate_trace.json --baseline-snapshots base_snaps.json --candidate-snapshots cand_snaps.json`.
5. Preview or apply save migrations: `replay-diff-kit migrate-save save_v1.json` and `replay-diff-kit migrate-save save_v1.json --apply --output save_v3.json`.
6. Compile/apply reversible JCS-preconditioned JSON Delta patches (`replay-diff-kit build-delta before.json after.json --output delta.json`, `replay-diff-kit apply-delta after.json delta.json --invert`) or import OpenTelemetry/OTLP span traces (`replay-diff-kit import-span-trace spans.json --output tape.json`).
7. Verify Computer-Use `computer_use_tape.jsonl` RFC 8785 JCS hash chains and bisect `0-100%` stage confidence regressions (`70%` default usable floor): `replay-diff-kit verify-cu-tape computer_use_tape.jsonl --usable-floor 70` and `replay-diff-kit bisect-cu-drift base.jsonl cand.jsonl --drift-threshold 10 --fail-on-drift`.
8. Record sealed tapes in Node/browser via `js/replay_tape.mjs` (`createTapeRecorder`, `hashTokens`, `fnv1aDual64Hex`).
9. Run tests: `PYTHONPATH=src python3 -m pytest -q` and `npm test` (`node --test js/replay_tape.test.mjs js/jcs.test.mjs`).

## Related Ecosystem

- Free Zero-API Computer-Use Onboarding & Pre-Click 70% Confidence Co-Pilot: https://teleionlabs.com/computer-use
- Local documentation index: [README.md](README.md), [llms.txt](llms.txt), [ATTRIBUTION_AND_PRIOR_ART.md](ATTRIBUTION_AND_PRIOR_ART.md)
