# Attribution, Prior Art, and Originality Notice

This repository contains **original, clean-room Python standard library and zero-dependency ESM JavaScript implementations** released under the MIT License (`LICENSE`). No third-party source code is copied or vendored.

| Concept Used | Foundational Author(s) / Standard | Reference | Our Implementation |
| :--- | :--- | :--- | :--- |
| FNV-1a Non-Cryptographic Hashing | G. Fowler, L. C. Noll, K.-P. Vo | FNV-1a 32/64-bit hash specification (public domain) | Dual-seed deterministic state hashing configured via `config/replay_grid.json`. |
| Constant-Time Digest Verification & SHA-256 | NIST; Python stdlib `hmac` | NIST FIPS 180-4; `hmac.compare_digest` | Immutable replay-tape `integrity_digest` verification. |
| Binary Search Bisection (`git bisect` pattern) | J. L. Bentley (1975) / Git bisect concept | Logarithmic fault-localization search | Exact `first_divergent_tick` bisector across two tick-to-digest traces. |
| Deterministic Fixed-Timestep Simulation | G. Fiedler (2004) | *Fix Your Timestep* conceptual pattern | Strict monotonically increasing frame-indexed input tapes and snapshot delta diffing. |
| Atomic Save-State Migration | POSIX atomic temp-file + rename pattern | `os.replace` with pre-write backup copy | Dry-run-first ordered schema migrator (`v1 -> v2 -> v3`). |

Please report any missing attribution or license notice issue via the repository tracker.
