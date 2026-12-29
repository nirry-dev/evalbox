"""Deterministic hidden-grader mutation-kill auditor.

Applies deterministic semantic mutants (AST-level for Python, line-token fallback
for other languages, or caller-supplied patches/functions) against a task's
hidden grader, computes the mutation-kill rate, flags surviving (potentially
equivalent or untested) mutants, and fails closed if:
  - the baseline reference solution fails the hidden grader,
  - the unedited public seed passes the hidden grader (when provided),
  - too few mutants are produced/evaluated, or
  - the mutation-kill rate falls below the threshold (default ``>= 0.90``).
"""

from __future__ import annotations

import ast
import copy
from dataclasses import asdict, dataclass, field
import os
import pathlib
import shutil
import subprocess
import tempfile
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from .hygiene import overlay_tree_lstat_safe, scrub_workspace, validate_safe_rel_path

__all__ = [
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

DEFAULT_MIN_KILL_RATE = 0.90
_MASK64 = (1 << 64) - 1

GraderFn = Callable[[pathlib.Path, float], Tuple[int, bool, str]]


class SplitMix64:
    """Deterministic 64-bit PRNG for reproducible mutant stratification."""

    def __init__(self, seed: int) -> None:
        self.state = seed & _MASK64

    def next_u64(self) -> int:
        self.state = (self.state + 0x9E3779B97F4A7C15) & _MASK64
        z = self.state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _MASK64
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _MASK64
        return (z ^ (z >> 31)) & _MASK64

    def next_int(self, upper_bound: int) -> int:
        if upper_bound <= 0:
            raise ValueError("upper_bound must be positive")
        bound = upper_bound & _MASK64
        threshold = ((-bound) & _MASK64) % bound
        while True:
            r = self.next_u64()
            prod = r * bound
            if (prod & _MASK64) >= threshold:
                return int((prod >> 64) & _MASK64)

    def shuffle(self, items: List[Any]) -> None:
        for i in range(len(items) - 1, 0, -1):
            j = self.next_int(i + 1)
            if i != j:
                items[i], items[j] = items[j], items[i]


@dataclass(frozen=True)
class MutantSpec:
    """Concrete mutated source file to evaluate against a hidden grader."""

    mutant_id: str
    rel_path: str
    operator: str
    lineno: int
    description: str
    mutated_source: str


@dataclass(frozen=True)
class MutantPatch:
    """Explicit mutant patch defined either by a transform function or replacement text."""

    mutant_id: str
    rel_path: str
    description: str
    apply: Optional[Callable[[str], str]] = None
    replacement: Optional[str] = None
    operator: str = "custom"
    lineno: int = 0


@dataclass(frozen=True)
class MutantOutcome:
    """Execution outcome for a single mutant."""

    mutant_id: str
    rel_path: str
    operator: str
    lineno: int
    description: str
    killed: bool
    timed_out: bool
    exit_code: int
    survived: bool
    error: Optional[str] = None


@dataclass
class MutationAuditResult:
    """Full fail-closed result of auditing a hidden grader with mutants."""

    ok: bool
    baseline_passed: bool
    baseline_exit_code: int
    anti_triviality_passed: Optional[bool]
    mutant_count: int
    killed_count: int
    survived_count: int
    kill_rate: float
    min_kill_rate: float
    per_file_kill_rates: Dict[str, float] = field(default_factory=dict)
    surviving_mutants: List[Dict[str, Any]] = field(default_factory=list)
    outcomes: List[Dict[str, Any]] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "baseline_passed": self.baseline_passed,
            "baseline_exit_code": self.baseline_exit_code,
            "anti_triviality_passed": self.anti_triviality_passed,
            "mutant_count": self.mutant_count,
            "killed_count": self.killed_count,
            "survived_count": self.survived_count,
            "kill_rate": round(self.kill_rate, 6),
            "min_kill_rate": self.min_kill_rate,
            "per_file_kill_rates": {k: round(v, 6) for k, v in self.per_file_kill_rates.items()},
            "surviving_mutants": list(self.surviving_mutants),
            "outcomes": list(self.outcomes),
            "errors": list(self.errors),
        }


_CMP_SWAPS: Dict[type, Tuple[type, str]] = {
    ast.Lt: (ast.LtE, "< -> <="),
    ast.LtE: (ast.Lt, "<= -> <"),
    ast.Gt: (ast.GtE, "> -> >="),
    ast.GtE: (ast.Gt, ">= -> >"),
    ast.Eq: (ast.NotEq, "== -> !="),
    ast.NotEq: (ast.Eq, "!= -> =="),
    ast.Is: (ast.IsNot, "is -> is not"),
    ast.IsNot: (ast.Is, "is not -> is"),
    ast.In: (ast.NotIn, "in -> not in"),
    ast.NotIn: (ast.In, "not in -> in"),
}

_BINOP_SWAPS: Dict[type, Tuple[type, str]] = {
    ast.Add: (ast.Sub, "+ -> -"),
    ast.Sub: (ast.Add, "- -> +"),
    ast.Mult: (ast.FloorDiv, "* -> //"),
    ast.Div: (ast.Mult, "/ -> *"),
    ast.FloorDiv: (ast.Mult, "// -> *"),
    ast.Mod: (ast.Add, "% -> +"),
}


def _index_ast_nodes(tree: ast.AST) -> List[ast.AST]:
    nodes: List[ast.AST] = []

    def visit(n: ast.AST) -> None:
        nodes.append(n)
        for child in ast.iter_child_nodes(n):
            visit(child)

    visit(tree)
    return nodes


def generate_python_ast_mutants(rel_path: str, source: str) -> List[MutantSpec]:
    """Generate syntactically valid, AST-distinct Python semantic mutants."""
    try:
        orig_tree = ast.parse(source)
    except SyntaxError:
        return []

    orig_dump = ast.dump(orig_tree, include_attributes=False)
    orig_nodes = _index_ast_nodes(orig_tree)
    candidates: List[Tuple[str, int, str, ast.AST]] = []

    for idx, node in enumerate(orig_nodes):
        lineno = getattr(node, "lineno", 1)

        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            if isinstance(node.left, ast.Name) and node.left.id == "__name__":
                continue
            op_cls = type(node.ops[0])
            if op_cls in _CMP_SWAPS:
                new_cls, desc = _CMP_SWAPS[op_cls]
                t_copy = copy.deepcopy(orig_tree)
                target = _index_ast_nodes(t_copy)[idx]
                assert isinstance(target, ast.Compare)
                target.ops[0] = new_cls()
                candidates.append(("comparison_boundary", lineno, f"Compare {desc}", t_copy))

        elif isinstance(node, ast.BinOp) and type(node.op) in _BINOP_SWAPS:
            new_cls, desc = _BINOP_SWAPS[type(node.op)]
            t_copy = copy.deepcopy(orig_tree)
            target = _index_ast_nodes(t_copy)[idx]
            assert isinstance(target, ast.BinOp)
            target.op = new_cls()
            candidates.append(("arithmetic_operator", lineno, f"BinOp {desc}", t_copy))

        elif isinstance(node, ast.BoolOp):
            new_op: ast.boolop = ast.Or() if isinstance(node.op, ast.And) else ast.And()
            desc = "and -> or" if isinstance(node.op, ast.And) else "or -> and"
            t_copy = copy.deepcopy(orig_tree)
            target = _index_ast_nodes(t_copy)[idx]
            assert isinstance(target, ast.BoolOp)
            target.op = new_op
            candidates.append(("boolean_logic", lineno, f"BoolOp {desc}", t_copy))

        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.Not, ast.USub)):
            t_copy = copy.deepcopy(orig_tree)
            u_target = _index_ast_nodes(t_copy)[idx]
            assert isinstance(u_target, ast.UnaryOp)
            if isinstance(u_target.op, ast.USub):
                u_target.op = ast.UAdd()
                candidates.append(("unary_sign", lineno, "Unary -x -> +x", t_copy))
            else:
                # Replace `not expr` with `expr` via double negation inversion.
                u_target.operand = ast.UnaryOp(op=ast.Not(), operand=u_target.operand)
                candidates.append(("unary_not_drop", lineno, "Drop not", t_copy))

        elif isinstance(node, ast.Constant) and isinstance(node.value, bool):
            t_copy = copy.deepcopy(orig_tree)
            target = _index_ast_nodes(t_copy)[idx]
            assert isinstance(target, ast.Constant)
            flipped = not node.value
            target.value = flipped
            candidates.append(("boolean_constant", lineno, f"Bool {node.value} -> {flipped}", t_copy))

        elif isinstance(node, ast.Constant) and type(node.value) is int:
            val = node.value
            new_val = 1 if val == 0 else (0 if val == 1 else val + 1)
            t_copy = copy.deepcopy(orig_tree)
            target = _index_ast_nodes(t_copy)[idx]
            assert isinstance(target, ast.Constant)
            target.value = new_val
            candidates.append(("numeric_off_by_one", lineno, f"Int {val} -> {new_val}", t_copy))

        elif isinstance(node, ast.Return) and node.value is not None:
            if not (isinstance(node.value, ast.Constant) and node.value.value is None):
                t_copy = copy.deepcopy(orig_tree)
                target = _index_ast_nodes(t_copy)[idx]
                assert isinstance(target, ast.Return)
                target.value = ast.Constant(value=None)
                candidates.append(("return_nullify", lineno, "Return expr -> return None", t_copy))

        elif isinstance(node, ast.If):
            if (
                isinstance(node.test, ast.Compare)
                and isinstance(node.test.left, ast.Name)
                and node.test.left.id == "__name__"
            ):
                continue
            t_copy = copy.deepcopy(orig_tree)
            target = _index_ast_nodes(t_copy)[idx]
            assert isinstance(target, ast.If)
            target.test = ast.UnaryOp(op=ast.Not(), operand=target.test)
            candidates.append(("branch_invert", lineno, "Invert if condition", t_copy))

        elif isinstance(node, (ast.For, ast.While)) and node.body:
            if not isinstance(node.body[-1], (ast.Break, ast.Return, ast.Raise)):
                t_copy = copy.deepcopy(orig_tree)
                target = _index_ast_nodes(t_copy)[idx]
                assert isinstance(target, (ast.For, ast.While))
                target.body.append(ast.Break())
                candidates.append(("loop_early_break", lineno, "Truncate loop after 1st iteration", t_copy))

        elif isinstance(node, ast.Slice) and (node.lower is not None or node.upper is not None):
            t_copy = copy.deepcopy(orig_tree)
            target = _index_ast_nodes(t_copy)[idx]
            assert isinstance(target, ast.Slice)
            if target.lower is not None:
                target.lower = ast.BinOp(left=target.lower, op=ast.Add(), right=ast.Constant(value=1))
                candidates.append(("slice_boundary", lineno, "Slice lower -> lower + 1", t_copy))
            elif target.upper is not None:
                target.upper = ast.BinOp(left=target.upper, op=ast.Sub(), right=ast.Constant(value=1))
                candidates.append(("slice_boundary", lineno, "Slice upper -> upper - 1", t_copy))

    mutants: List[MutantSpec] = []
    seen_dumps: Set[str] = {orig_dump}
    for op_kind, lineno, desc, m_tree in candidates:
        ast.fix_missing_locations(m_tree)
        m_dump = ast.dump(m_tree, include_attributes=False)
        if m_dump in seen_dumps:
            continue
        try:
            mutated_code = ast.unparse(m_tree) + "\n"
            reparsed = ast.parse(mutated_code)
            if ast.dump(reparsed, include_attributes=False) in seen_dumps:
                continue
        except SyntaxError:
            continue
        seen_dumps.add(m_dump)
        mutants.append(
            MutantSpec(
                mutant_id=f"M{len(mutants) + 1:03d}",
                rel_path=rel_path,
                operator=op_kind,
                lineno=lineno,
                description=desc,
                mutated_source=mutated_code,
            )
        )
    return mutants


def generate_generic_line_mutants(rel_path: str, source: str) -> List[MutantSpec]:
    """Deterministic token-swap fallback for non-Python source files."""
    rules = [
        ("comparison_boundary", "!=", "==", "!= -> =="),
        ("comparison_boundary", "==", "!=", "== -> !="),
        ("comparison_boundary", "<=", "<", "<= -> <"),
        ("comparison_boundary", ">=", ">", ">= -> >"),
        ("boolean_constant", "true", "false", "true -> false"),
        ("boolean_constant", "false", "true", "false -> true"),
        ("arithmetic_operator", " + ", " - ", "+ -> -"),
        ("arithmetic_operator", " - ", " + ", "- -> +"),
    ]
    lines = source.splitlines(keepends=True)
    mutants: List[MutantSpec] = []
    seen: Set[str] = {source}
    for idx, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", "//", "/*", "*")):
            continue
        for op_kind, needle, repl, desc in rules:
            if needle in line:
                mut_line = line.replace(needle, repl, 1)
                mut_src = "".join(lines[:idx] + [mut_line] + lines[idx + 1 :])
                if mut_src not in seen:
                    seen.add(mut_src)
                    mutants.append(
                        MutantSpec(
                            mutant_id=f"M{len(mutants) + 1:03d}",
                            rel_path=rel_path,
                            operator=op_kind,
                            lineno=idx + 1,
                            description=desc,
                            mutated_source=mut_src,
                        )
                    )
    return mutants


def collect_stratified_mutants(
    solution_dir: pathlib.Path,
    *,
    max_mutants: int = 24,
    seed: int = 0xE7A1_B0C5_0100,
) -> List[MutantSpec]:
    """Collect mutants round-robin across files and operator categories."""
    per_file: Dict[str, List[MutantSpec]] = {}
    for root, dirs, files in os.walk(solution_dir, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in (".git", "__pycache__"))
        for fname in sorted(files):
            fpath = pathlib.Path(root) / fname
            if os.path.islink(fpath):
                continue
            rel = fpath.relative_to(solution_dir).as_posix()
            try:
                src = fpath.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            if fname.endswith(".py"):
                m_list = generate_python_ast_mutants(rel, src)
            elif fname.endswith((".swift", ".js", ".ts", ".go", ".rs", ".sh")):
                m_list = generate_generic_line_mutants(rel, src)
            else:
                m_list = []
            if m_list:
                per_file[rel] = m_list

    if not per_file or max_mutants <= 0:
        return []

    rng = SplitMix64(seed)
    buckets: Dict[str, List[MutantSpec]] = {}
    for rel, m_list in sorted(per_file.items()):
        by_op: Dict[str, List[MutantSpec]] = {}
        for m in m_list:
            by_op.setdefault(m.operator, []).append(m)
        for op_list in by_op.values():
            rng.shuffle(op_list)
        interleaved: List[MutantSpec] = []
        op_keys = sorted(by_op.keys())
        pos = 0
        while True:
            added = False
            for k in op_keys:
                if pos < len(by_op[k]):
                    interleaved.append(by_op[k][pos])
                    added = True
            if not added:
                break
            pos += 1
        buckets[rel] = interleaved

    selected: List[MutantSpec] = []
    file_keys = sorted(buckets.keys())
    idx = 0
    while len(selected) < max_mutants:
        progressed = False
        for fk in file_keys:
            if idx < len(buckets[fk]):
                m = buckets[fk][idx]
                selected.append(
                    MutantSpec(
                        mutant_id=f"M{len(selected) + 1:03d}",
                        rel_path=m.rel_path,
                        operator=m.operator,
                        lineno=m.lineno,
                        description=m.description,
                        mutated_source=m.mutated_source,
                    )
                )
                progressed = True
                if len(selected) >= max_mutants:
                    break
        if not progressed:
            break
        idx += 1
    return selected


def _decode_output(val: Union[str, bytes, None]) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return val


def _make_subprocess_grader(hidden_cmd: Union[str, Sequence[str]]) -> GraderFn:
    def _run(work_dir: pathlib.Path, timeout_seconds: float) -> Tuple[int, bool, str]:
        env = dict(os.environ)
        env.update(
            {
                "TZ": "UTC",
                "LANG": "C.UTF-8",
                "LC_ALL": "C.UTF-8",
                "PYTHONHASHSEED": "0",
                "PYTHONDONTWRITEBYTECODE": "1",
            }
        )
        use_shell = isinstance(hidden_cmd, str)
        try:
            proc = subprocess.run(
                hidden_cmd,
                cwd=str(work_dir),
                env=env,
                shell=use_shell,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout_seconds,
                check=False,
            )
            return proc.returncode, False, (proc.stdout or "") + (proc.stderr or "")
        except subprocess.TimeoutExpired as exc:
            out = _decode_output(exc.stdout)
            err = _decode_output(exc.stderr)
            return 124, True, out + err

    return _run


def _resolve_mutant_source(reference_dir: pathlib.Path, item: Union[MutantSpec, MutantPatch]) -> MutantSpec:
    if isinstance(item, MutantSpec):
        validate_safe_rel_path(reference_dir, item.rel_path)
        return item
    src_path = validate_safe_rel_path(reference_dir, item.rel_path)
    if not src_path.is_file():
        raise FileNotFoundError(f"mutant target file missing in reference_dir: '{item.rel_path}'")
    orig = src_path.read_text(encoding="utf-8")
    if item.apply is not None:
        mutated = item.apply(orig)
    elif item.replacement is not None:
        mutated = item.replacement
    else:
        raise ValueError(f"MutantPatch '{item.mutant_id}' requires either 'apply' or 'replacement'")
    return MutantSpec(
        mutant_id=item.mutant_id,
        rel_path=item.rel_path,
        operator=item.operator,
        lineno=item.lineno,
        description=item.description,
        mutated_source=mutated,
    )


def _prepare_work_dir(
    dst: pathlib.Path,
    *,
    reference_dir: pathlib.Path,
    hidden_dir: Optional[pathlib.Path],
    public_seed_dir: Optional[pathlib.Path],
    mutant: Optional[MutantSpec] = None,
) -> None:
    if public_seed_dir is not None:
        shutil.copytree(public_seed_dir, dst, symlinks=True)
        overlay_tree_lstat_safe(reference_dir, dst)
    else:
        shutil.copytree(reference_dir, dst, symlinks=True)

    scrub_workspace(dst)

    if mutant is not None:
        target = validate_safe_rel_path(dst, mutant.rel_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(mutant.mutated_source, encoding="utf-8")

    if hidden_dir is not None:
        overlay_tree_lstat_safe(hidden_dir, dst)


def audit_mutations(
    reference_dir: pathlib.Path,
    *,
    hidden_dir: Optional[pathlib.Path] = None,
    hidden_cmd: Optional[Union[str, Sequence[str]]] = None,
    grader_fn: Optional[GraderFn] = None,
    public_seed_dir: Optional[pathlib.Path] = None,
    mutants: Optional[Sequence[Union[MutantSpec, MutantPatch]]] = None,
    min_mutants: int = 1,
    max_mutants: int = 24,
    min_kill_rate: float = DEFAULT_MIN_KILL_RATE,
    require_nonzero_per_file: bool = True,
    timeout_seconds: float = 15.0,
    seed: int = 0xE7A1_B0C5_0100,
) -> MutationAuditResult:
    """Audit a hidden grader's mutation-kill rate (fail-closed).

    Either ``grader_fn`` or ``hidden_cmd`` must be supplied.
    """
    reference_dir = pathlib.Path(reference_dir)
    if not reference_dir.is_dir():
        raise FileNotFoundError(f"reference_dir does not exist: '{reference_dir}'")
    if hidden_dir is not None:
        hidden_dir = pathlib.Path(hidden_dir)
        if not hidden_dir.is_dir():
            raise FileNotFoundError(f"hidden_dir does not exist: '{hidden_dir}'")
    if public_seed_dir is not None:
        public_seed_dir = pathlib.Path(public_seed_dir)
        if not public_seed_dir.is_dir():
            raise FileNotFoundError(f"public_seed_dir does not exist: '{public_seed_dir}'")
    if not (0.0 < min_kill_rate <= 1.0):
        raise ValueError(f"min_kill_rate must be in (0, 1], got {min_kill_rate}")

    if grader_fn is None:
        if hidden_cmd is None:
            raise ValueError("either grader_fn or hidden_cmd must be provided")
        run_grader = _make_subprocess_grader(hidden_cmd)
    else:
        run_grader = grader_fn

    errors: List[str] = []
    anti_triviality_passed: Optional[bool] = None

    with tempfile.TemporaryDirectory(prefix="evalbox-mut-") as tmp_root:
        tmp_p = pathlib.Path(tmp_root)

        # 1. Optional anti-triviality check: unedited public seed must FAIL hidden grader.
        if public_seed_dir is not None:
            seed_work = tmp_p / "seed"
            shutil.copytree(public_seed_dir, seed_work, symlinks=True)
            scrub_workspace(seed_work)
            if hidden_dir is not None:
                overlay_tree_lstat_safe(hidden_dir, seed_work)
            rc_seed, timed_out_seed, _ = run_grader(seed_work, timeout_seconds)
            anti_triviality_passed = (rc_seed != 0) or timed_out_seed
            if not anti_triviality_passed:
                errors.append("anti_triviality_failed: unedited public_seed_dir already passes hidden grader")

        # 2. Baseline reference solvability check (fail-closed if baseline fails).
        ref_work = tmp_p / "baseline"
        _prepare_work_dir(
            ref_work,
            reference_dir=reference_dir,
            hidden_dir=hidden_dir,
            public_seed_dir=public_seed_dir,
        )
        rc_ref, timed_out_ref, out_ref = run_grader(ref_work, timeout_seconds)
        baseline_passed = (rc_ref == 0) and (not timed_out_ref)
        if not baseline_passed:
            snippet = (out_ref or "").strip()[:240]
            errors.append(
                f"baseline_failed: reference solution failed hidden grader (exit={rc_ref}, timeout={timed_out_ref}): {snippet}"
            )
            return MutationAuditResult(
                ok=False,
                baseline_passed=False,
                baseline_exit_code=rc_ref,
                anti_triviality_passed=anti_triviality_passed,
                mutant_count=0,
                killed_count=0,
                survived_count=0,
                kill_rate=0.0,
                min_kill_rate=min_kill_rate,
                errors=errors,
            )

        # 3. Resolve explicit mutants or generate stratified AST/line mutants.
        if mutants is not None:
            resolved_mutants = [_resolve_mutant_source(reference_dir, item) for item in mutants]
        else:
            resolved_mutants = collect_stratified_mutants(
                reference_dir,
                max_mutants=max_mutants,
                seed=seed,
            )

        if len(resolved_mutants) < min_mutants:
            errors.append(
                f"insufficient_mutants: evaluated {len(resolved_mutants)} mutant(s), fewer than min_mutants={min_mutants}"
            )

        outcomes: List[MutantOutcome] = []
        per_file_kills: Dict[str, List[bool]] = {}

        for m in resolved_mutants:
            m_work = tmp_p / f"mutant_{m.mutant_id}"
            _prepare_work_dir(
                m_work,
                reference_dir=reference_dir,
                hidden_dir=hidden_dir,
                public_seed_dir=public_seed_dir,
                mutant=m,
            )
            err_text: Optional[str] = None
            try:
                rc_m, timed_out_m, _ = run_grader(m_work, timeout_seconds)
                killed = (rc_m != 0) or timed_out_m
            except Exception as exc:  # pragma: no cover - defensive fail-closed
                rc_m, timed_out_m, killed = -1, False, False
                err_text = str(exc)
                errors.append(f"mutant_runner_error[{m.mutant_id}]: {exc}")

            per_file_kills.setdefault(m.rel_path, []).append(killed)
            outcomes.append(
                MutantOutcome(
                    mutant_id=m.mutant_id,
                    rel_path=m.rel_path,
                    operator=m.operator,
                    lineno=m.lineno,
                    description=m.description,
                    killed=killed,
                    timed_out=timed_out_m,
                    exit_code=rc_m,
                    survived=not killed,
                    error=err_text,
                )
            )

    total = len(outcomes)
    killed_count = sum(1 for o in outcomes if o.killed)
    survived_list = [asdict(o) for o in outcomes if o.survived]
    survived_count = len(survived_list)
    kill_rate = (float(killed_count) / float(total)) if total > 0 else 0.0

    if total == 0:
        errors.append("zero_mutants: no mutants were evaluated")
    elif kill_rate + 1e-12 < min_kill_rate:
        errors.append(
            f"kill_rate_below_threshold: {kill_rate:.1%} ({killed_count}/{total}) < required {min_kill_rate:.1%}"
        )

    per_file_rates: Dict[str, float] = {}
    for rel, flags in sorted(per_file_kills.items()):
        rate = float(sum(1 for f in flags if f)) / float(len(flags))
        per_file_rates[rel] = rate
        if require_nonzero_per_file and rate == 0.0:
            errors.append(
                f"untested_file: 0% mutation kill rate on '{rel}' ({len(flags)} surviving/equivalent mutant(s))"
            )

    return MutationAuditResult(
        ok=len(errors) == 0,
        baseline_passed=True,
        baseline_exit_code=rc_ref,
        anti_triviality_passed=anti_triviality_passed,
        mutant_count=total,
        killed_count=killed_count,
        survived_count=survived_count,
        kill_rate=kill_rate,
        min_kill_rate=min_kill_rate,
        per_file_kill_rates=per_file_rates,
        surviving_mutants=survived_list,
        outcomes=[asdict(o) for o in outcomes],
        errors=errors,
    )
