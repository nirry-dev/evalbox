"""Regression tests for evalbox 0.1.1 review fixes."""

from __future__ import annotations

import io
import os
import pathlib
import shutil
import stat
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

from evalbox import __version__
from evalbox.cli import main as cli_main
from evalbox.container import _default_subprocess_runner, detect_engine
from evalbox.hygiene import HygieneError, _remove_entry_nofollow, overlay_tree_lstat_safe
from evalbox.mutations import (
    MutantPatch,
    MutantSpec,
    _make_subprocess_grader,
    _prepare_work_dir,
    audit_mutations,
)


def _create_windows_junction(link: pathlib.Path, target: pathlib.Path) -> bool:
    if os.name != "nt":
        return False
    proc = subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return proc.returncode == 0


class TestEvalboxReviewFixes(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_prepare_work_dir_copies_with_symlinks_true(self):
        ref = self.root / "ref"
        seed = self.root / "seed"
        ref.mkdir()
        seed.mkdir()
        (ref / "sol.py").write_text("x = 1\n", encoding="utf-8")
        (seed / "sol.py").write_text("x = 0\n", encoding="utf-8")

        orig_copytree = shutil.copytree
        calls = []

        def spy_copytree(*args, **kwargs):
            calls.append(kwargs.get("symlinks"))
            return orig_copytree(*args, **kwargs)

        with mock.patch("evalbox.mutations.shutil.copytree", side_effect=spy_copytree):
            _prepare_work_dir(
                self.root / "dst1",
                reference_dir=ref,
                hidden_dir=None,
                public_seed_dir=None,
            )
            _prepare_work_dir(
                self.root / "dst2",
                reference_dir=ref,
                hidden_dir=None,
                public_seed_dir=seed,
            )
        self.assertEqual(calls, [True, True])

    def test_audit_mutations_seed_copy_uses_symlinks_true(self):
        ref = self.root / "ref"
        seed = self.root / "seed"
        ref.mkdir()
        seed.mkdir()
        (ref / "sol.py").write_text("def f():\n    return 1\n", encoding="utf-8")
        (seed / "sol.py").write_text("def f():\n    return 0\n", encoding="utf-8")

        orig_copytree = shutil.copytree
        calls = []

        def spy_copytree(*args, **kwargs):
            calls.append(kwargs.get("symlinks"))
            return orig_copytree(*args, **kwargs)

        def fake_grader(work_dir: pathlib.Path, timeout: float):
            text = (work_dir / "sol.py").read_text(encoding="utf-8")
            return (0 if "return 1" in text else 1), False, ""

        with mock.patch("evalbox.mutations.shutil.copytree", side_effect=spy_copytree):
            audit_mutations(ref, grader_fn=fake_grader, public_seed_dir=seed, max_mutants=2)
        self.assertTrue(calls)
        self.assertTrue(all(flag is True for flag in calls))

    def test_mutant_patch_and_spec_reject_traversal_rel_path(self):
        ref = self.root / "ref"
        ref.mkdir()
        (ref / "sol.py").write_text("x = 1\n", encoding="utf-8")

        for bad_rel in ("../escape.py", "/etc/passwd", "C:/escape.py"):
            with self.subTest(bad_rel=bad_rel):
                patch = MutantPatch(
                    mutant_id="M1",
                    rel_path=bad_rel,
                    description="escape",
                    replacement="x = 2\n",
                )
                with self.assertRaises(HygieneError):
                    audit_mutations(
                        ref,
                        grader_fn=lambda wd, t: (0, False, ""),
                        mutants=[patch],
                    )
                spec = MutantSpec(
                    mutant_id="M2",
                    rel_path=bad_rel,
                    operator="custom",
                    lineno=1,
                    description="escape",
                    mutated_source="x = 2\n",
                )
                with self.assertRaises(HygieneError):
                    audit_mutations(
                        ref,
                        grader_fn=lambda wd, t: (0, False, ""),
                        mutants=[spec],
                    )

    def test_mutations_subprocess_utf8_and_timeout_bytes(self):
        grader = _make_subprocess_grader(["fake-cmd"])
        captured = {}

        def fake_run(*args, **kwargs):
            captured.update(kwargs)
            return subprocess.CompletedProcess(args[0], 0, stdout="ok", stderr="")

        with mock.patch("evalbox.mutations.subprocess.run", side_effect=fake_run):
            rc, timed_out, out = grader(self.root, 1.0)
        self.assertEqual((rc, timed_out, out), (0, False, "ok"))
        self.assertEqual(captured.get("encoding"), "utf-8")
        self.assertEqual(captured.get("errors"), "replace")

        timeout_exc = subprocess.TimeoutExpired(
            cmd=["fake-cmd"],
            timeout=1.0,
            output=b"partial-\xff",
            stderr=b"err-\xfe",
        )
        with mock.patch("evalbox.mutations.subprocess.run", side_effect=timeout_exc):
            rc, timed_out, out = grader(self.root, 1.0)
        self.assertEqual(rc, 124)
        self.assertTrue(timed_out)
        self.assertIn("partial-", out)
        self.assertIn("err-", out)

    def test_container_subprocess_utf8_and_timeout_bytes(self):
        captured = {}

        def fake_run(*args, **kwargs):
            captured.update(kwargs)
            return subprocess.CompletedProcess(args[0], 0, stdout="{}", stderr="")

        with mock.patch("evalbox.container.subprocess.run", side_effect=fake_run):
            rc, timed_out, out, err = _default_subprocess_runner(["docker", "run"], 5)
        self.assertEqual((rc, timed_out, out, err), (0, False, "{}", ""))
        self.assertEqual(captured.get("encoding"), "utf-8")
        self.assertEqual(captured.get("errors"), "replace")

        det_captured = {}

        def fake_det_run(*args, **kwargs):
            det_captured.update(kwargs)
            return subprocess.CompletedProcess(args[0], 0, stdout='{"ServerVersion":"27.0"}', stderr="")

        with mock.patch("evalbox.container.shutil.which", return_value="docker"), mock.patch(
            "evalbox.container.subprocess.run", side_effect=fake_det_run
        ):
            status = detect_engine("docker")
        self.assertTrue(status.daemon_running)
        self.assertEqual(det_captured.get("encoding"), "utf-8")
        self.assertEqual(det_captured.get("errors"), "replace")

        timeout_exc = subprocess.TimeoutExpired(
            cmd=["docker", "run"],
            timeout=5,
            output=b"out-\xff",
            stderr=b"err-\xfe",
        )
        with mock.patch("evalbox.container.subprocess.run", side_effect=timeout_exc):
            rc, timed_out, out, err = _default_subprocess_runner(["docker", "run"], 5)
        self.assertEqual(rc, 124)
        self.assertTrue(timed_out)
        self.assertIn("out-", out)
        self.assertIn("err-", err)

    def test_remove_entry_nofollow_uses_rmdir_for_dir_reparse_point(self):
        fake_path = self.root / "junction"
        fake_stat = mock.Mock()
        fake_stat.st_mode = stat.S_IFDIR | 0o755
        fake_stat.st_file_attributes = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)

        with mock.patch("evalbox.hygiene.os.lstat", return_value=fake_stat), mock.patch(
            "evalbox.hygiene.os.rmdir"
        ) as m_rmdir, mock.patch("evalbox.hygiene.os.unlink") as m_unlink, mock.patch(
            "evalbox.hygiene.shutil.rmtree"
        ) as m_rmtree, mock.patch.object(
            stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400, create=True
        ):
            _remove_entry_nofollow(fake_path)
        m_rmdir.assert_called_once_with(fake_path)
        m_unlink.assert_not_called()
        m_rmtree.assert_not_called()

    def test_remove_entry_nofollow_falls_back_to_unlink_if_rmdir_fails(self):
        fake_path = self.root / "dirlink"
        fake_stat = mock.Mock()
        fake_stat.st_mode = stat.S_IFDIR | 0o755
        fake_stat.st_file_attributes = 0x400

        with mock.patch("evalbox.hygiene.os.lstat", return_value=fake_stat), mock.patch(
            "evalbox.hygiene.os.rmdir", side_effect=OSError("not a dir")
        ) as m_rmdir, mock.patch("evalbox.hygiene.os.unlink") as m_unlink, mock.patch.object(
            stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400, create=True
        ):
            _remove_entry_nofollow(fake_path)
        m_rmdir.assert_called_once_with(fake_path)
        m_unlink.assert_called_once_with(fake_path)

    @unittest.skipUnless(os.name == "nt", "Windows NTFS junction test")
    def test_windows_junction_removed_without_touching_target(self):
        dst = self.root / "dst"
        src = self.root / "src"
        inner = dst / "inner_target"
        dst.mkdir()
        src.mkdir()
        inner.mkdir()
        sentinel = inner / "keep.txt"
        sentinel.write_text("safe\n", encoding="utf-8")

        junc1 = dst / "junc_remove"
        junc2 = dst / "junc_overlay"
        if not (_create_windows_junction(junc1, inner) and _create_windows_junction(junc2, inner)):
            self.skipTest("mklink /J unavailable in this environment")

        _remove_entry_nofollow(junc1)
        self.assertFalse(os.path.lexists(junc1))
        self.assertTrue(sentinel.is_file())

        (src / "junc_overlay").write_text("replaced\n", encoding="utf-8")
        overlay_tree_lstat_safe(src, dst)
        self.assertEqual((dst / "junc_overlay").read_text(encoding="utf-8"), "replaced\n")
        self.assertTrue(sentinel.is_file())

    def test_cli_version_flag(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit) as ctx:
                cli_main(["--version"])
        self.assertEqual(ctx.exception.code, 0)
        self.assertIn(__version__, buf.getvalue())
        self.assertIn("evalbox", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
