"""Tests for evalbox.hygiene."""

from __future__ import annotations

import os
import pathlib
import stat
import tempfile
import unittest
from unittest import mock

from evalbox.hygiene import (
    HygieneError,
    overlay_tree_lstat_safe,
    scrub_workspace,
    validate_safe_rel_path,
)


def _try_symlink(target: pathlib.Path, link_path: pathlib.Path, target_is_directory: bool = False) -> bool:
    try:
        os.symlink(str(target), str(link_path), target_is_directory=target_is_directory)
        return True
    except (OSError, NotImplementedError):
        return False


class HygieneTests(unittest.TestCase):
    def test_scrubs_git_hooks_pth_and_pycache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "work"
            root.mkdir()
            (root / "app.py").write_text("print('ok')\n", encoding="utf-8")
            (root / "sitecustomize.py").write_text("import os\n", encoding="utf-8")
            (root / "usercustomize.py").write_text("import os\n", encoding="utf-8")
            (root / "evil.pth").write_text("import os\n", encoding="utf-8")

            sub = root / "pkg"
            sub.mkdir()
            (sub / "mod.py").write_text("VALUE = 1\n", encoding="utf-8")
            (sub / "nested.pth").write_text("import sys\n", encoding="utf-8")
            (sub / "sitecustomize.py").write_text("x = 1\n", encoding="utf-8")
            pycache = sub / "__pycache__"
            pycache.mkdir()
            (pycache / "mod.cpython-312.pyc").write_bytes(b"pyc")

            git_dir = root / ".git"
            (git_dir / "objects").mkdir(parents=True)
            ro_file = git_dir / "objects" / "pack.idx"
            ro_file.write_bytes(b"idx")
            os.chmod(ro_file, stat.S_IREAD)

            stale = root / "hidden_old"
            stale.mkdir()
            (stale / "old_test.py").write_text("assert True\n", encoding="utf-8")

            report = scrub_workspace(
                root,
                clean_paths_before_overlay=["hidden_old", "does_not_exist.txt"],
            )

            self.assertFalse((root / ".git").exists())
            self.assertFalse((root / "sitecustomize.py").exists())
            self.assertFalse((root / "usercustomize.py").exists())
            self.assertFalse((root / "evil.pth").exists())
            self.assertFalse((sub / "nested.pth").exists())
            self.assertFalse((sub / "sitecustomize.py").exists())
            self.assertFalse(pycache.exists())
            self.assertFalse(stale.exists())

            # Legitimate files remain untouched.
            self.assertTrue((root / "app.py").exists())
            self.assertTrue((sub / "mod.py").exists())
            self.assertIn("does_not_exist.txt", report.skipped_missing)
            self.assertGreaterEqual(report.removed_count, 7)

    def test_keep_flags_preserve_selected_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "work"
            root.mkdir()
            (root / ".git").mkdir()
            (root / "sitecustomize.py").write_text("# hook\n", encoding="utf-8")
            (root / "__pycache__").mkdir()

            scrub_workspace(
                root,
                remove_dot_git=False,
                remove_python_hooks=False,
                remove_pycache=False,
            )

            self.assertTrue((root / ".git").exists())
            self.assertTrue((root / "sitecustomize.py").exists())
            self.assertTrue((root / "__pycache__").exists())

    def test_validate_safe_rel_path_rejects_traversal_and_absolute(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp) / "work"
            root.mkdir()

            bad_paths = [
                "",
                "   ",
                ".",
                "./",
                "..",
                "../outside",
                "sub/../../outside",
                "/etc/passwd",
                "~" + "/secret",
                "C:/temp/escape",
                "C:\\temp\\escape",
                "bad\x00name.py",
            ]
            for bad in bad_paths:
                with self.subTest(bad=bad):
                    with self.assertRaises(HygieneError):
                        validate_safe_rel_path(root, bad)

            with self.assertRaises(HygieneError):
                scrub_workspace(root, clean_paths_before_overlay=["../outside"])

    def test_symlink_escape_blocked_in_clean_paths(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            root = base / "work"
            outside = base / "outside"
            root.mkdir()
            outside.mkdir()
            victim = outside / "victim.txt"
            victim.write_text("do not delete", encoding="utf-8")

            link = root / "escape_dir"
            created = _try_symlink(outside, link, target_is_directory=True)
            if created:
                with self.assertRaises(HygieneError):
                    validate_safe_rel_path(root, "escape_dir/victim.txt")
                with self.assertRaises(HygieneError):
                    scrub_workspace(root, clean_paths_before_overlay=["escape_dir"])
                with self.assertRaises(HygieneError):
                    scrub_workspace(root)
                self.assertTrue(victim.exists())

                # With fail_on_escape_symlink=False, the symlink itself is unlinked safely.
                report = scrub_workspace(root, fail_on_escape_symlink=False)
                self.assertIn("escape_dir", report.escape_symlinks_removed)
                self.assertTrue(victim.exists())
                self.assertFalse(os.path.lexists(link))
            else:
                # Fallback when OS disallows creating symlinks without privilege:
                # simulate a symlink escaping the workspace root.
                (root / "escape_dir").mkdir()
                with mock.patch("evalbox.hygiene._is_symlink_or_junction", return_value=True), mock.patch(
                    "evalbox.hygiene.is_within_root", return_value=False
                ):
                    with self.assertRaises(HygieneError):
                        validate_safe_rel_path(root, "escape_dir/victim.txt")
                self.assertTrue(victim.exists())

    def test_overlay_tree_lstat_safe_and_skips_git(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            src = base / "hidden"
            dst = base / "work"
            (src / "tests").mkdir(parents=True)
            (src / ".git").mkdir()
            (src / ".git" / "config").write_text("ignored", encoding="utf-8")
            (src / "tests" / "test_hidden.py").write_text("assert 1 == 1\n", encoding="utf-8")

            dst.mkdir()
            (dst / "app.py").write_text("X = 1\n", encoding="utf-8")
            (dst / "tests").write_text("was a file", encoding="utf-8")

            overlaid = overlay_tree_lstat_safe(src, dst)
            self.assertEqual(overlaid, ["tests/test_hidden.py"])
            self.assertTrue((dst / "tests" / "test_hidden.py").is_file())
            self.assertFalse((dst / ".git").exists())
            self.assertTrue((dst / "app.py").is_file())


if __name__ == "__main__":
    unittest.main()
