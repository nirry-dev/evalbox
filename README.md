# evalbox

Rootless cross-OS Linux container grader and hidden-test mutation-kill auditor.
Pure Python 3.9+ standard library — zero runtime dependencies.

## Features

- **Workspace hygiene (`evalbox.hygiene`)**: Removes `.git`, `sitecustomize.py`,
  `usercustomize.py`, `*.pth`, `__pycache__`, and declared pre-overlay paths
  while blocking parent-directory and symlink traversal escapes.
- **Hardened container runner (`evalbox.container`)**: Constructs deterministic,
  rootless Docker / Podman / OrbStack CLI invocations with `--network=none`,
  `--read-only`, bounded `--tmpfs`, `--cap-drop=ALL`,
  `--security-opt=no-new-privileges`, CPU/memory/PID limits, `TZ=UTC`,
  `LC_ALL=C.UTF-8`, `PYTHONHASHSEED=0`, and optional strict `@sha256:...`
  digest pinning. Gracefully detects unavailable or stopped daemons.
- **Mutation-kill auditor (`evalbox.mutations`)**: Applies deterministic AST
  mutants (Python), line-token mutants (other languages), or custom mutant
  patches/functions against a task's hidden grader, flags surviving/equivalent
  mutants, and fails closed if the reference baseline fails or kill rate falls
  below `0.90` (90%).

## Install

```sh
pip install nirrylabs-evalbox
```

Imports as `evalbox` and installs the `evalbox` CLI.

## CLI

```sh
evalbox scrub ./work --clean tests/hidden
evalbox grade --work-dir ./work --cmd "python -m unittest" --engine docker --dry-run
evalbox grade --work-dir ./work --cmd "pytest -q" --image ghcr.io/example/grader@sha256:... --strict-digest --dry-run
evalbox audit-mutations --reference ./ref --hidden ./hidden --hidden-cmd "python -m unittest" --min-kill-rate 0.90
```

## Development

```sh
python -m unittest discover -s tests -v
```

## License

MIT © 2026 Nirry. See [LICENSE](LICENSE).
