# Changelog

## 0.1.1 — 2026-12-29

### Fixed
- `mutations`: Copy trees with `symlinks=True` before `scrub_workspace(dst)` so escaping symlinks are never followed prior to scrubbing.
- `mutations`: Validate `MutantPatch.rel_path` (and `MutantSpec.rel_path`) via `validate_safe_rel_path`.
- `mutations`: Pass `encoding="utf-8", errors="replace"` to `subprocess.run(..., text=True)` and decode `TimeoutExpired` `bytes` stdout/stderr safely.
- `hygiene`: Remove Windows directory junctions and directory symlinks via `os.rmdir()` (with `os.unlink()` fallback) in `_remove_entry_nofollow()` and `overlay_tree_lstat_safe()`.
- `container`: Pass `encoding="utf-8", errors="replace"` to `subprocess.run` and decode `TimeoutExpired` `bytes` stdout/stderr safely.
- `cli`: Add `--version`.

## 0.1.0 — 2026-12-29

- Initial zero-dependency release of `evalbox`.
- Added `evalbox.hygiene` for scrubbing `.git`, Python startup hooks (`sitecustomize.py`, `usercustomize.py`, `*.pth`), `__pycache__`, and `clean_paths_before_overlay` with symlink traversal protection and `lstat`-safe overlays.
- Added `evalbox.container` for hardened Docker/Podman/OrbStack CLI generation, strict `@sha256:...` digest enforcement, dry-run inspection, and graceful stopped-daemon detection.
- Added `evalbox.mutations` for deterministic semantic mutation generation, explicit patch auditing, and fail-closed `>= 0.90` mutation-kill enforcement.
- Added `evalbox` CLI (`scrub`, `grade`, `audit-mutations`).
