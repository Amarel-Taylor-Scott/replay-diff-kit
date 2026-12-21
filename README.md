# replay-diff-kit

Domain-agnostic, pure-stdlib deterministic simulation replay debugger, binary-search FNV-1a state-hash divergence bisector, JSON snapshot delta viewer, and versioned save-state schema migrator.

Zero third-party Python runtime dependencies, zero cloud or local-model calls, and zero npm runtime dependencies in the optional Node/browser ESM helper (`js/replay_tape.mjs`). Plugs directly into `canvas2d-loop-kit`, `webgl3d-sandbox-kit`, or any fixed-timestep deterministic tick-loop engine.

## Features

- **Immutable input tapes**: Canonical frame-indexed JSON schema (`schema_version`, `seed`, `engine_version`, `tick_rate_hz`, strictly increasing `frames[]`, optional `metadata`) sealed with a SHA-256 `integrity_digest` verified in constant time.
- **Cross-runtime RFC 8785 JCS & volatile-path exclusions**: Standalone pure-stdlib Python (`canonicalize_jcs`, `strip_volatile_paths`, `compute_jcs_digest`, `diff_after_volatile_strip`) and zero-dependency ESM JS (`js/jcs.mjs`) canonicalizers verified byte-for-byte over `config/jcs_parity_vectors.json` (UTF-16 code-unit key ordering, ECMAScript IEEE-754 number formatting, and wildcard volatile-path stripping such as `$.frames[*].wall_clock_ms`).
- **Exact divergence bisector**: Binary search over two tick-to-digest traces (or callback predicate mode) reporting `first_divergent_tick`, `preceding_matching_tick`, exact `probe_count`, probe history, and leaf `snapshot_delta_paths` when snapshots are present. Accepts flat tick maps, `frames[]` lists, `tick`/`hash` (`canvas2d-loop-kit`), and `frame`/`stateHash` (`webgl3d-sandbox-kit`).
- **Deterministic snapshot diff**: Sorted traversal of JSON snapshots reporting `added`, `removed`, and `changed` leaf paths with rounded `numeric_delta`, optional tolerance `epsilon`, bool-vs-int type distinction, and grid-enforced depth/entry/path limits.
- **Versioned save-state migrator**: Ordered pure migration chain (`v1 -> v2 -> v3`) with atomic dry-run preview by default, verified backup copy requirement on `--apply`, atomic temp-file replacement, and rollback-safe failure handling.
- **Reversible RFC 8785 JCS Delta patches & OpenTelemetry span import**: Compile algebraically invertible JSON `Delta` patches (`build_reversible_delta`, `apply_delta_patch`, `invert_delta_patch`) sealed with constant-time pre/post JCS SHA-256 digests, and convert OpenTelemetry / OTLP (`resourceSpans` or flat span arrays) directly into SHA-256-sealed `InputTape` bundles (`spans_to_tape`) for `bisect_traces()`.
- **Computer-Use `computer_use_tape.jsonl` RFC 8785 JCS verifier & `0-100%` stage confidence drift bisector**: Verify hash-chained `universal.computer_use_tape_step.v1` step tapes emitted by `org-brain-generator` `v0.11.0` (`verify_computer_use_tape_chain`, `seal_computer_use_tape`, `load_computer_use_tape_jsonl`) and binary-search two Computer-Use runs (`bisect_computer_use_confidence_drift`) to pinpoint the exact first stage dropping below the `70%` default usable confidence floor or regressing across visual/interaction/console/overflow/hygiene axes.
- **Configuration Settings Grid**: All hash parameters (`fnv1a_offset_basis`, `fnv1a_prime`, `fnv1a_bitmask`, `fnv1a_dual_seed`, `fnv1a_hex_width`), limits, chunk size, timeout, schema versions, backup settings, and exit codes live in `config/replay_grid.json` governed by `NodeGrid`, `ParameterBounds`, and `GridLedger`.

## Installation

```bash
cd /home/username/packages/replay-diff-kit
python3 -m pip install --no-deps --no-build-isolation -e .
```

## CLI Usage

```bash
# Inspect active NodeGrid parameters, regimes, constraints, and ledger
replay-diff-kit grid-status
replay-diff-kit grid-status --regime strict_precision

# Validate tape schema, ordering, bounds, and SHA-256 integrity digest
replay-diff-kit validate-tape path/to/tape.json

# Compare two JSON snapshots and report deterministic leaf deltas
replay-diff-kit diff-snapshots left.json right.json --epsilon 0.000001

# Emit RFC 8785 JCS canonical JSON and SHA-256 digest while stripping volatile paths
replay-diff-kit canonicalize-jcs snapshot.json --use-default-exclusions
replay-diff-kit canonicalize-jcs snapshot.json --exclude-path '$.frames[*].wall_clock_ms'

# Binary-search two run traces for the exact first divergent tick
replay-diff-kit bisect baseline_trace.json candidate_trace.json \
  --baseline-snapshots base_snaps.json \
  --candidate-snapshots cand_snaps.json

# Preview v1 -> v2 -> v3 migration without modifying disk (dry-run default)
replay-diff-kit migrate-save save_v1.json

# Apply migration atomically with verified .bak backup copy
replay-diff-kit migrate-save save_v1.json --apply --output save_v3.json

# Compile, apply, and algebraically invert a JCS-preconditioned JSON Delta patch
replay-diff-kit build-delta before.json after.json --output delta.json
replay-diff-kit apply-delta before.json delta.json
replay-diff-kit apply-delta after.json delta.json --invert

# Convert OpenTelemetry / OTLP span JSON into a SHA-256-sealed replay tape
replay-diff-kit import-span-trace otlp_spans.json --seed 42 --output imported_tape.json

# Verify a Computer-Use computer_use_tape.jsonl RFC 8785 JCS hash chain and 0-100 confidence posture
replay-diff-kit verify-cu-tape computer_use_tape.jsonl --usable-floor 70 --fail-on-below-floor

# Binary-search two Computer-Use JCS tapes for the exact first stage with 0-100 confidence drift
replay-diff-kit bisect-cu-drift baseline_cu_tape.jsonl candidate_cu_tape.jsonl --drift-threshold 10 --usable-floor 70 --fail-on-drift
```

Exit codes are resolved from `config/replay_grid.json`:
- `exit_code_ok` (`0`): success
- `exit_code_error` (`1`): runtime, IO, grid, diff, bisect, or migration error
- `exit_code_mismatch` (`2`): tape validation/tamper failure or `--fail-on-divergence`

## Engine Integration (`canvas2d-loop-kit` & `webgl3d-sandbox-kit`)

Use the pure zero-dependency helper `js/replay_tape.mjs` in browsers or Node >= 18:

```js
import { createTapeRecorder, hashTokens, fnv1aDual64Hex } from "./js/replay_tape.mjs";

const recorder = createTapeRecorder({
  seed: 1337,
  engineVersion: "kernel-0.1.0",
  tickRateHz: 60,
  hashMode: "fnv1a_32",
});

recorder.recordFrame(0, { moveX: 1, moveY: 0, action: false }, state, true);
const sealed = await recorder.exportSealedTape();
```

- `hashTokens(tokens)` matches `canvas2d-loop-kit` (`prng.js` trailing `"|"` FNV-1a 32-bit digest).
- `fnv1aDual64Hex(canonicalJson, tick)` matches `webgl3d-sandbox-kit` (`kernel3d.js` dual-lane FNV-1a digest).
- `sealTape()` uses Web Crypto `SubtleCrypto` (`SHA-256`) so tapes sealed in JS verify identically with Python `validate_tape()`.

## Verification

```bash
PYTHONPATH=src python3 -m pytest -q
node --test js/replay_tape.test.mjs js/jcs.test.mjs
```

## Conformance Gates

- `ZeroHardcodedValuesAstGate`: `src/replay_diff_kit/*.py` allows only canonical numeric identities `{0, 1, -1, 0.0, 1.0}`, booleans, and empty literals inline.
- `DomainAgnosticNamingGate`: filenames, Python symbols, and JSON keys/IDs use only universal computational terms.
- `PureHelperContractGate`: `js/replay_tape.mjs` has no DOM/clock/random/network references and `package.json` keeps empty `dependencies`.
- `ZeroEmDashGate`: prevents em-dash characters across source and documentation files.

## Related Free Teleion Labs Ecosystem

- [org-brain-generator (v0.11.0)](https://github.com/Amarel-Taylor-Scott/org-brain-generator): Pure-stdlib MIT Analog `0-100` Epistemic Org Brain generator emitting RFC 8785 JCS `computer_use_tape.jsonl` journeys (`70%` default usable confidence floor).
- [Teleion Labs 0-100 Analog Confidence & Contention Grader](https://teleionlabs.com/grader): Free continuous `0-100` epistemic confidence and contention evaluator.
- [SKILL.md](SKILL.md) | [llms.txt](llms.txt) | [ATTRIBUTION_AND_PRIOR_ART.md](ATTRIBUTION_AND_PRIOR_ART.md)

## License

MIT. See [LICENSE](LICENSE).
