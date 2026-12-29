"""Command-line interface for evalbox."""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from typing import Optional, Sequence

from . import __version__
from .container import ContainerConfig, DigestPinError, run_container_grade
from .hygiene import HygieneError, scrub_workspace
from .mutations import DEFAULT_MIN_KILL_RATE, audit_mutations


def _emit(payload: dict) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evalbox",
        description="Rootless cross-OS container grader and hidden-test mutation-kill auditor.",
    )
    parser.add_argument("--version", action="version", version=f"evalbox {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scrub = sub.add_parser("scrub", help="Scrub unsafe hooks, .git, __pycache__, and declared pre-overlay paths.")
    p_scrub.add_argument("work_dir", help="Workspace directory to scrub.")
    p_scrub.add_argument("--clean", action="append", default=[], help="Relative path to remove before overlay (repeatable).")
    p_scrub.add_argument("--keep-git", action="store_true", help="Do not remove .git entries.")
    p_scrub.add_argument("--keep-hooks", action="store_true", help="Do not remove sitecustomize.py, usercustomize.py, or *.pth.")
    p_scrub.add_argument("--keep-pycache", action="store_true", help="Do not remove __pycache__ directories.")
    p_scrub.add_argument("--allow-escape-symlinks", action="store_true", help="Unlink escaping symlinks instead of raising an error.")

    p_grade = sub.add_parser("grade", help="Build or execute a hardened rootless container grading command.")
    p_grade.add_argument("--work-dir", required=True, help="Prepared workspace directory to mount at /work.")
    p_grade.add_argument("--cmd", required=True, help="Shell command to execute inside the container.")
    p_grade.add_argument("--engine", choices=("docker", "podman"), default="docker", help="Container CLI engine.")
    p_grade.add_argument("--image", default="python:3.12-slim", help="OCI image reference (pin @sha256:... for strict mode).")
    p_grade.add_argument("--strict-digest", action="store_true", help="Require image@sha256:<64-hex> digest pinning.")
    p_grade.add_argument("--dry-run", action="store_true", help="Emit the hardened CLI command without running a daemon.")
    p_grade.add_argument("--cpus", default="2", help="CPU limit (e.g. 2, 1.5).")
    p_grade.add_argument("--memory", default="2g", help="Memory limit (e.g. 2g, 512m).")
    p_grade.add_argument("--pids-limit", type=int, default=256, help="Maximum container PIDs.")
    p_grade.add_argument("--timeout", type=int, default=120, help="Execution timeout in seconds.")
    p_grade.add_argument("--read-only-work", action="store_true", help="Mount /work read-only.")

    p_mut = sub.add_parser("audit-mutations", help="Audit a hidden grader's mutation-kill rate (fail-closed).")
    p_mut.add_argument("--reference", required=True, help="Reference solution directory.")
    p_mut.add_argument("--hidden", default=None, help="Hidden grader fixture directory to overlay.")
    p_mut.add_argument("--hidden-cmd", required=True, help="Hidden grader command to execute.")
    p_mut.add_argument("--seed-dir", default=None, help="Optional unedited public seed directory for anti-triviality check.")
    p_mut.add_argument("--min-mutants", type=int, default=1, help="Minimum required mutant count.")
    p_mut.add_argument("--max-mutants", type=int, default=24, help="Maximum mutants to evaluate.")
    p_mut.add_argument("--min-kill-rate", type=float, default=DEFAULT_MIN_KILL_RATE, help="Required mutation kill rate (default 0.90).")
    p_mut.add_argument("--seed", type=int, default=0xE7A1_B0C5_0100, help="Deterministic PRNG seed.")
    p_mut.add_argument("--timeout", type=float, default=15.0, help="Per-mutant grader timeout in seconds.")
    p_mut.add_argument("--allow-zero-per-file", action="store_true", help="Do not fail solely because one file has 0% kill rate.")
    p_mut.add_argument("--json-out", default=None, help="Optional path to write the JSON audit report.")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scrub":
            report = scrub_workspace(
                pathlib.Path(args.work_dir),
                clean_paths_before_overlay=args.clean,
                remove_dot_git=not args.keep_git,
                remove_python_hooks=not args.keep_hooks,
                remove_pycache=not args.keep_pycache,
                fail_on_escape_symlink=not args.allow_escape_symlinks,
            )
            _emit({"ok": True, **report.to_dict()})
            return 0

        if args.command == "grade":
            cfg = ContainerConfig(
                engine=args.engine,
                image=args.image,
                strict_digest=args.strict_digest,
                cpus=args.cpus,
                memory=args.memory,
                pids_limit=args.pids_limit,
                timeout_seconds=args.timeout,
                read_only_work=args.read_only_work,
            )
            result = run_container_grade(
                pathlib.Path(args.work_dir),
                args.cmd,
                cfg,
                dry_run=args.dry_run,
            )
            _emit(result.to_dict())
            return 0 if result.ok else 1

        if args.command == "audit-mutations":
            audit = audit_mutations(
                pathlib.Path(args.reference),
                hidden_dir=pathlib.Path(args.hidden) if args.hidden else None,
                hidden_cmd=args.hidden_cmd,
                public_seed_dir=pathlib.Path(args.seed_dir) if args.seed_dir else None,
                min_mutants=args.min_mutants,
                max_mutants=args.max_mutants,
                min_kill_rate=args.min_kill_rate,
                require_nonzero_per_file=not args.allow_zero_per_file,
                timeout_seconds=args.timeout,
                seed=args.seed,
            )
            payload = audit.to_dict()
            if args.json_out:
                out_path = pathlib.Path(args.json_out)
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            _emit(payload)
            return 0 if audit.ok else 1

    except (HygieneError, DigestPinError, ValueError, FileNotFoundError) as exc:
        _emit({"ok": False, "error": str(exc)})
        return 2

    return 2


if __name__ == "__main__":
    sys.exit(main())
