"""Pure-stdlib deterministic replay debugger, divergence bisector, and save-state migrator."""

from .bisector import BisectError, bisect_traces, bisect_with_probes
from .gates import (
    DomainAgnosticNamingGate,
    GateViolation,
    PureHelperContractGate,
    ZeroEmDashGate,
    ZeroHardcodedValuesAstGate,
    run_all_gates,
)
from .grid_runtime import (
    GridLedger,
    GridValidationError,
    NodeGrid,
    ParameterBounds,
    load_default_grid,
    resolve_default_grid_path,
)
from .jcs_adapter import (
    canonical_json_rfc8785,
    compare_tape_canonicalization,
    is_evidence_core_available,
    seal_tape_jcs,
)
from .migrator import (
    MigrationError,
    default_migration_steps,
    migrate_save_data,
    migrate_save_file,
)
from .snapshot_diff import SnapshotDiffError, diff_snapshots, format_diff_report
from .tape import (
    InputTape,
    TapeValidationError,
    build_tape,
    canonical_json_bytes,
    canonical_json_text,
    compute_state_digest,
    compute_tape_digest,
    extract_trace_bundle,
    fnv1a_32_hex,
    fnv1a_32_update,
    fnv1a_dual64_hex,
    fnv1a_tokens_hex,
    load_tape,
    save_tape,
    sha256_hex,
    validate_tape,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "BisectError",
    "DomainAgnosticNamingGate",
    "GateViolation",
    "GridLedger",
    "GridValidationError",
    "InputTape",
    "MigrationError",
    "NodeGrid",
    "ParameterBounds",
    "PureHelperContractGate",
    "SnapshotDiffError",
    "TapeValidationError",
    "ZeroEmDashGate",
    "ZeroHardcodedValuesAstGate",
    "bisect_traces",
    "bisect_with_probes",
    "build_tape",
    "canonical_json_bytes",
    "canonical_json_rfc8785",
    "canonical_json_text",
    "compare_tape_canonicalization",
    "compute_state_digest",
    "compute_tape_digest",
    "default_migration_steps",
    "diff_snapshots",
    "extract_trace_bundle",
    "fnv1a_32_hex",
    "fnv1a_32_update",
    "fnv1a_dual64_hex",
    "fnv1a_tokens_hex",
    "format_diff_report",
    "is_evidence_core_available",
    "load_default_grid",
    "load_tape",
    "migrate_save_data",
    "migrate_save_file",
    "resolve_default_grid_path",
    "run_all_gates",
    "save_tape",
    "seal_tape_jcs",
    "sha256_hex",
    "validate_tape",
]
