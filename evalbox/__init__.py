"""evalbox — Rootless cross-OS container grader & hidden-test mutation-kill auditor.

Zero runtime dependencies (Python 3.9+ stdlib only).
"""

from .container import (
    DEFAULT_IMAGE,
    DEFAULT_USER,
    HARDENED_ENV,
    SUPPORTED_ENGINES,
    ContainerConfig,
    ContainerError,
    DigestPinError,
    EngineStatus,
    GradeResult,
    build_run_argv,
    detect_engine,
    is_digest_pinned,
    render_dockerfile,
    run_container_grade,
    validate_container_config,
)
from .hygiene import (
    DEFAULT_SCRUB_GLOBS,
    DEFAULT_SCRUB_NAMES,
    HygieneError,
    ScrubReport,
    is_within_root,
    overlay_tree_lstat_safe,
    scrub_workspace,
    validate_safe_rel_path,
)
from .mutations import (
    DEFAULT_MIN_KILL_RATE,
    MutantOutcome,
    MutantPatch,
    MutantSpec,
    MutationAuditResult,
    SplitMix64,
    audit_mutations,
    collect_stratified_mutants,
    generate_generic_line_mutants,
    generate_python_ast_mutants,
)

__version__ = "0.1.1"

__all__ = [
    "__version__",
    # hygiene
    "HygieneError",
    "ScrubReport",
    "DEFAULT_SCRUB_NAMES",
    "DEFAULT_SCRUB_GLOBS",
    "is_within_root",
    "validate_safe_rel_path",
    "scrub_workspace",
    "overlay_tree_lstat_safe",
    # container
    "SUPPORTED_ENGINES",
    "DEFAULT_IMAGE",
    "DEFAULT_USER",
    "HARDENED_ENV",
    "ContainerError",
    "DigestPinError",
    "ContainerConfig",
    "EngineStatus",
    "GradeResult",
    "is_digest_pinned",
    "validate_container_config",
    "build_run_argv",
    "detect_engine",
    "run_container_grade",
    "render_dockerfile",
    # mutations
    "DEFAULT_MIN_KILL_RATE",
    "SplitMix64",
    "MutantSpec",
    "MutantPatch",
    "MutantOutcome",
    "MutationAuditResult",
    "generate_python_ast_mutants",
    "generate_generic_line_mutants",
    "collect_stratified_mutants",
    "audit_mutations",
]
