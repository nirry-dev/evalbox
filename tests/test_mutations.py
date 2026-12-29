"""Tests for evalbox.mutations."""

from __future__ import annotations

import pathlib
import sys
import tempfile
import unittest

from evalbox.mutations import (
    MutantPatch,
    SplitMix64,
    audit_mutations,
    generate_python_ast_mutants,
)


class MutationTests(unittest.TestCase):
    def test_splitmix64_is_deterministic(self) -> None:
        a = SplitMix64(12345)
        b = SplitMix64(12345)
        self.assertEqual([a.next_u64() for _ in range(5)], [b.next_u64() for _ in range(5)])

    def test_generate_python_ast_mutants_produces_valid_variants(self) -> None:
        src = (
            "def clamp(x, lo, hi):\n"
            "    if x < lo:\n"
            "        return lo\n"
            "    if x > hi:\n"
            "        return hi\n"
            "    return x\n"
        )
        mutants = generate_python_ast_mutants("clamp.py", src)
        self.assertGreaterEqual(len(mutants), 6)
        ops = {m.operator for m in mutants}
        self.assertIn("comparison_boundary", ops)
        self.assertIn("branch_invert", ops)
        self.assertIn("return_nullify", ops)

    def test_audit_passes_at_90_percent_and_above(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ref = pathlib.Path(tmp) / "ref"
            ref.mkdir()
            (ref / "sol.py").write_text("VALUE = 0\n", encoding="utf-8")

            patches = [
                MutantPatch(
                    mutant_id=f"M{i:02d}",
                    rel_path="sol.py",
                    description=f"set VALUE={i}",
                    replacement=f"VALUE = {i}\n",
                )
                for i in range(1, 11)
            ]

            # Kills 9 of 10 mutants (VALUE=10 survives) -> 90.0% exact threshold pass.
            def grader(work_dir: pathlib.Path, timeout: float) -> tuple[int, bool, str]:
                text = (work_dir / "sol.py").read_text(encoding="utf-8")
                if "VALUE = 0" in text or "VALUE = 10" in text:
                    return 0, False, "ok"
                return 1, False, "killed"

            res = audit_mutations(ref, grader_fn=grader, mutants=patches, min_kill_rate=0.90)
            self.assertTrue(res.ok)
            self.assertTrue(res.baseline_passed)
            self.assertEqual(res.killed_count, 9)
            self.assertEqual(res.survived_count, 1)
            self.assertAlmostEqual(res.kill_rate, 0.9)
            self.assertEqual(res.surviving_mutants[0]["mutant_id"], "M10")

    def test_audit_fails_below_90_percent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ref = pathlib.Path(tmp) / "ref"
            ref.mkdir()
            (ref / "sol.py").write_text("VALUE = 0\n", encoding="utf-8")

            patches = [
                MutantPatch(
                    mutant_id=f"M{i:02d}",
                    rel_path="sol.py",
                    description=f"set VALUE={i}",
                    replacement=f"VALUE = {i}\n",
                )
                for i in range(1, 11)
            ]

            # Kills only 8 of 10 -> 80% < 90% fail-closed.
            def weak_grader(work_dir: pathlib.Path, timeout: float) -> tuple[int, bool, str]:
                text = (work_dir / "sol.py").read_text(encoding="utf-8")
                if "VALUE = 0" in text or "VALUE = 9" in text or "VALUE = 10" in text:
                    return 0, False, "ok"
                return 1, False, "killed"

            res = audit_mutations(ref, grader_fn=weak_grader, mutants=patches, min_kill_rate=0.90)
            self.assertFalse(res.ok)
            self.assertEqual(res.killed_count, 8)
            self.assertEqual(res.survived_count, 2)
            self.assertAlmostEqual(res.kill_rate, 0.8)
            self.assertTrue(any("kill_rate_below_threshold" in e for e in res.errors))

    def test_audit_fails_closed_when_baseline_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ref = pathlib.Path(tmp) / "ref"
            ref.mkdir()
            (ref / "sol.py").write_text("VALUE = 0\n", encoding="utf-8")

            calls = 0

            def broken_grader(work_dir: pathlib.Path, timeout: float) -> tuple[int, bool, str]:
                nonlocal calls
                calls += 1
                return 1, False, "baseline boom"

            patches = [
                MutantPatch(
                    mutant_id="M01",
                    rel_path="sol.py",
                    description="flip",
                    replacement="VALUE = 1\n",
                )
            ]
            res = audit_mutations(ref, grader_fn=broken_grader, mutants=patches)
            self.assertFalse(res.ok)
            self.assertFalse(res.baseline_passed)
            self.assertEqual(res.mutant_count, 0)
            self.assertEqual(calls, 1)
            self.assertTrue(any("baseline_failed" in e for e in res.errors))

    def test_audit_fails_anti_triviality_when_seed_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            seed = base / "seed"
            ref = base / "ref"
            seed.mkdir()
            ref.mkdir()
            (seed / "sol.py").write_text("def f(): return 1\n", encoding="utf-8")
            (ref / "sol.py").write_text("def f(): return 2\n", encoding="utf-8")

            def trivial_grader(work_dir: pathlib.Path, timeout: float) -> tuple[int, bool, str]:
                return 0, False, "always passes"

            res = audit_mutations(
                ref,
                public_seed_dir=seed,
                grader_fn=trivial_grader,
                mutants=[
                    MutantPatch(
                        mutant_id="M01",
                        rel_path="sol.py",
                        description="noop",
                        replacement="def f(): return 3\n",
                    )
                ],
            )
            self.assertFalse(res.ok)
            self.assertFalse(res.anti_triviality_passed)
            self.assertTrue(any("anti_triviality_failed" in e for e in res.errors))

    def test_audit_end_to_end_with_real_subprocess_grader(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            seed = base / "seed"
            ref = base / "ref"
            hidden = base / "hidden"
            seed.mkdir()
            ref.mkdir()
            hidden.mkdir()

            (seed / "calc.py").write_text("def add(a, b):\n    return 0\n", encoding="utf-8")
            (ref / "calc.py").write_text("def add(a, b):\n    return a + b\n", encoding="utf-8")
            (hidden / "test_hidden.py").write_text(
                "import calc\nassert calc.add(2, 3) == 5\nassert calc.add(-1, 4) == 3\n",
                encoding="utf-8",
            )

            res = audit_mutations(
                ref,
                hidden_dir=hidden,
                public_seed_dir=seed,
                hidden_cmd=[sys.executable, "test_hidden.py"],
                min_mutants=2,
                min_kill_rate=0.90,
            )
            self.assertTrue(res.ok, msg=f"unexpected errors: {res.errors}")
            self.assertTrue(res.anti_triviality_passed)
            self.assertTrue(res.baseline_passed)
            self.assertEqual(res.kill_rate, 1.0)


if __name__ == "__main__":
    unittest.main()
