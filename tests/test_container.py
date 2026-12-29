"""Tests for evalbox.container."""

from __future__ import annotations

import pathlib
import subprocess
import tempfile
import unittest
from unittest import mock

from evalbox.container import (
    ContainerConfig,
    DigestPinError,
    build_run_argv,
    detect_engine,
    is_digest_pinned,
    render_dockerfile,
    run_container_grade,
)

VALID_DIGEST = "ghcr.io/example/grader@sha256:" + ("a" * 64)


class ContainerTests(unittest.TestCase):
    def test_build_run_argv_hardening_invariants_docker_and_podman(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            for engine in ("docker", "podman"):
                with self.subTest(engine=engine):
                    cfg = ContainerConfig(
                        engine=engine,
                        image=VALID_DIGEST,
                        strict_digest=True,
                        cpus="1.5",
                        memory="1g",
                        pids_limit=128,
                    )
                    argv = build_run_argv(work, "python -m unittest", cfg)
                    self.assertEqual(argv[0], engine)
                    self.assertIn("--rm", argv)
                    self.assertIn("--network=none", argv)
                    self.assertIn("--read-only", argv)
                    self.assertIn("--cap-drop=ALL", argv)
                    self.assertIn("--security-opt=no-new-privileges", argv)
                    self.assertIn("--pids-limit=128", argv)
                    self.assertIn("--memory=1g", argv)
                    self.assertIn("--cpus=1.5", argv)
                    self.assertIn("--user=10001:10001", argv)
                    self.assertIn("/tmp:rw,noexec,nosuid,size=256m", argv)
                    self.assertIn("TZ=UTC", argv)
                    self.assertIn("LANG=C.UTF-8", argv)
                    self.assertIn("LC_ALL=C.UTF-8", argv)
                    self.assertIn("PYTHONHASHSEED=0", argv)
                    self.assertIn("PYTHONDONTWRITEBYTECODE=1", argv)
                    self.assertIn(VALID_DIGEST, argv)

    def test_digest_pin_enforcement(self) -> None:
        self.assertTrue(is_digest_pinned(VALID_DIGEST))
        self.assertFalse(is_digest_pinned("python:3.12-slim"))
        self.assertFalse(is_digest_pinned("python@sha256:abcd"))
        self.assertFalse(is_digest_pinned("python@sha256:" + ("A" * 64)))

        with tempfile.TemporaryDirectory() as tmp:
            cfg = ContainerConfig(image="python:3.12-slim", strict_digest=True)
            with self.assertRaises(DigestPinError):
                build_run_argv(pathlib.Path(tmp), "true", cfg)

    def test_rejects_root_user_invalid_engine_and_hardened_env_override(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            work = pathlib.Path(tmp)
            with self.assertRaises(ValueError):
                build_run_argv(work, "true", ContainerConfig(user="0:0"))
            with self.assertRaises(ValueError):
                build_run_argv(work, "true", ContainerConfig(engine="runc"))
            with self.assertRaises(ValueError):
                build_run_argv(work, "true", ContainerConfig(pids_limit=0))
            with self.assertRaises(ValueError):
                build_run_argv(work, "true", ContainerConfig(extra_env={"PYTHONHASHSEED": "42"}))

    def test_dry_run_skips_daemon(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("evalbox.container.detect_engine") as mocked_detect:
                res = run_container_grade(
                    pathlib.Path(tmp),
                    "echo hi",
                    ContainerConfig(image=VALID_DIGEST, strict_digest=True),
                    dry_run=True,
                )
            mocked_detect.assert_not_called()
            self.assertTrue(res.ok)
            self.assertTrue(res.dry_run)
            self.assertTrue(res.digest_pinned)
            self.assertIn("--network=none", res.argv)

    def test_graceful_detection_when_engine_missing_or_daemon_stopped(self) -> None:
        with mock.patch("shutil.which", return_value=None):
            status = detect_engine("docker")
            self.assertFalse(status.available)
            self.assertFalse(status.daemon_running)
            self.assertIn("not found", status.reason or "")

        fake_proc = subprocess.CompletedProcess(
            args=["docker", "info"],
            returncode=1,
            stdout="",
            stderr="Cannot connect to the Docker daemon\n",
        )
        with mock.patch("shutil.which", return_value="/usr/bin/docker"), mock.patch(
            "subprocess.run", return_value=fake_proc
        ):
            status = detect_engine("docker")
            self.assertTrue(status.available)
            self.assertFalse(status.daemon_running)
            self.assertIn("daemon unavailable", status.reason or "")

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch("shutil.which", return_value=None):
                res = run_container_grade(pathlib.Path(tmp), "true")
                self.assertFalse(res.ok)
                self.assertFalse(res.passed)
                self.assertIsNotNone(res.error)

    def test_runner_hook_executes_and_hashes_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def ok_runner(argv: list[str], timeout: int) -> tuple[int, bool, str, str]:
                return 0, False, "ALL PASS\n", ""

            res = run_container_grade(pathlib.Path(tmp), "pytest", runner=ok_runner)
            self.assertTrue(res.ok)
            self.assertTrue(res.passed)
            self.assertIsNotNone(res.output_sha256)
            self.assertEqual(len(res.output_sha256 or ""), 64)

            def timeout_runner(argv: list[str], timeout: int) -> tuple[int, bool, str, str]:
                return 124, True, "", "timeout"

            res_to = run_container_grade(pathlib.Path(tmp), "sleep 999", runner=timeout_runner)
            self.assertFalse(res_to.ok)
            self.assertTrue(res_to.timed_out)

    def test_render_dockerfile_contains_hardened_defaults(self) -> None:
        df = render_dockerfile("python:3.12-slim")
        self.assertIn("USER 10001:10001", df)
        self.assertIn("PYTHONHASHSEED=0", df)
        self.assertIn("TZ=UTC", df)


if __name__ == "__main__":
    unittest.main()
