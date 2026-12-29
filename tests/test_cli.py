"""CLI smoke tests for evalbox."""

from __future__ import annotations

import contextlib
import io
import json
import pathlib
import sys
import tempfile
import unittest

from evalbox.cli import main as cli_main

VALID_DIGEST = "ghcr.io/example/grader@sha256:" + ("b" * 64)


class CliTests(unittest.TestCase):
    def _run(self, argv: list[str]) -> tuple[int, dict]:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli_main(argv)
        return rc, json.loads(buf.getvalue())

    def test_cli_scrub_and_traversal_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "evil.pth").write_text("pass\n", encoding="utf-8")
            rc, data = self._run(["scrub", str(root)])
            self.assertEqual(rc, 0)
            self.assertTrue(data["ok"])
            self.assertFalse((root / "evil.pth").exists())

            rc_bad, data_bad = self._run(["scrub", str(root), "--clean", "../escape"])
            self.assertEqual(rc_bad, 2)
            self.assertFalse(data_bad["ok"])

    def test_cli_grade_dry_run_and_strict_digest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            rc_bad, _ = self._run(
                ["grade", "--work-dir", tmp, "--cmd", "true", "--strict-digest", "--dry-run"]
            )
            self.assertEqual(rc_bad, 2)

            rc_ok, data_ok = self._run(
                [
                    "grade",
                    "--work-dir",
                    tmp,
                    "--cmd",
                    "echo ok",
                    "--engine",
                    "podman",
                    "--image",
                    VALID_DIGEST,
                    "--strict-digest",
                    "--dry-run",
                ]
            )
            self.assertEqual(rc_ok, 0)
            self.assertTrue(data_ok["ok"])
            self.assertTrue(data_ok["dry_run"])
            self.assertEqual(data_ok["argv"][0], "podman")

    def test_cli_audit_mutations_and_json_out(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = pathlib.Path(tmp)
            ref = base / "ref"
            hidden = base / "hidden"
            ref.mkdir()
            hidden.mkdir()
            (ref / "f.py").write_text("def double(x):\n    return x * 2\n", encoding="utf-8")
            (hidden / "check.py").write_text(
                "import f\nassert f.double(3) == 6\nassert f.double(5) == 10\n",
                encoding="utf-8",
            )
            out_file = base / "report.json"
            rc, data = self._run(
                [
                    "audit-mutations",
                    "--reference",
                    str(ref),
                    "--hidden",
                    str(hidden),
                    "--hidden-cmd",
                    f'"{sys.executable}" check.py',
                    "--min-mutants",
                    "2",
                    "--json-out",
                    str(out_file),
                ]
            )
            self.assertEqual(rc, 0, msg=str(data))
            self.assertTrue(data["ok"])
            self.assertTrue(out_file.is_file())


if __name__ == "__main__":
    unittest.main()
