# Changelog

## 0.1.0 — 2026-12-29

- Initial zero-dependency release of `evalbox`.
- Added `evalbox.hygiene` for scrubbing `.git`, Python startup hooks (`sitecustomize.py`, `usercustomize.py`, `*.pth`), `__pycache__`, and `clean_paths_before_overlay` with symlink traversal protection and `lstat`-safe overlays.
- Added `evalbox.container` for hardened Docker/Podman/OrbStack CLI generation, strict `@sha256:...` digest enforcement, dry-run inspection, and graceful stopped-daemon detection.
- Added `evalbox.mutations` for deterministic semantic mutation generation, explicit patch auditing, and fail-closed `>= 0.90` mutation-kill enforcement.
- Added `evalbox` CLI (`scrub`, `grade`, `audit-mutations`).
