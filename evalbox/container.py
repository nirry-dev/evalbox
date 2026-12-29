"""Hardened rootless Docker / Podman / OrbStack container invocation builder & runner.

Builds deterministic, network-isolated, capability-dropped OCI CLI invocations:
  - ``--network=none``
  - ``--read-only`` root filesystem with bounded ``--tmpfs`` scratch mounts
  - ``--cap-drop=ALL`` and ``--security-opt=no-new-privileges``
  - CPU, memory, and PID limits
  - Deterministic ``TZ=UTC``, ``LANG=C.UTF-8``, ``LC_ALL=C.UTF-8``,
    ``PYTHONHASHSEED=0``, and ``PYTHONDONTWRITEBYTECODE=1``
  - Optional strict digest pinning (``image@sha256:<64-hex>``)

Gracefully reports unavailable executables or stopped daemons so offline unit
tests and dry-run inspections never fail when Docker/Podman is not running.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

__all__ = [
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
]

SUPPORTED_ENGINES: Tuple[str, ...] = ("docker", "podman")
DEFAULT_IMAGE = "python:3.12-slim"
DEFAULT_USER = "10001:10001"

HARDENED_ENV: Dict[str, str] = {
    "TZ": "UTC",
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "PYTHONHASHSEED": "0",
    "PYTHONDONTWRITEBYTECODE": "1",
}

_DIGEST_RE = re.compile(r"^[^\s@]+@sha256:[0-9a-f]{64}$")
_SIZE_RE = re.compile(r"^[1-9][0-9]*[bkmgBKMG]?$")
_CPUS_RE = re.compile(r"^(?:[1-9][0-9]*(?:\.[0-9]+)?|0\.[0-9]*[1-9][0-9]*)$")
_USER_RE = re.compile(r"^[0-9]+(?::[0-9]+)?$")
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")

RunnerFn = Callable[[List[str], int], Tuple[int, bool, str, str]]


class ContainerError(RuntimeError):
    """Base error for container configuration or execution issues."""


class DigestPinError(ValueError):
    """Raised when strict digest mode is enabled for an unpinned image reference."""


@dataclass
class ContainerConfig:
    """Configuration for a hardened rootless OCI grading invocation."""

    engine: str = "docker"
    image: str = DEFAULT_IMAGE
    strict_digest: bool = False
    cpus: str = "2"
    memory: str = "2g"
    pids_limit: int = 256
    tmp_size: str = "256m"
    home_tmp_size: str = "128m"
    user: str = DEFAULT_USER
    timeout_seconds: int = 120
    work_mount: str = "/work"
    read_only_work: bool = False
    extra_env: Dict[str, str] = field(default_factory=dict)


@dataclass
class EngineStatus:
    """Result of probing a local OCI engine executable and daemon."""

    engine: str
    executable: Optional[str]
    available: bool
    daemon_running: bool
    version: Optional[str] = None
    rootless: Optional[bool] = None
    orbstack: bool = False
    reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "engine": self.engine,
            "executable": self.executable,
            "available": self.available,
            "daemon_running": self.daemon_running,
            "version": self.version,
            "rootless": self.rootless,
            "orbstack": self.orbstack,
            "reason": self.reason,
        }


@dataclass
class GradeResult:
    """Outcome of a container grading invocation (or dry-run inspection)."""

    ok: bool
    passed: bool
    exit_code: int
    timed_out: bool
    dry_run: bool
    engine: str
    image: str
    digest_pinned: bool
    argv: List[str]
    output_sha256: Optional[str] = None
    stdout: str = ""
    stderr: str = ""
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "passed": self.passed,
            "exit_code": self.exit_code,
            "timed_out": self.timed_out,
            "dry_run": self.dry_run,
            "engine": self.engine,
            "image": self.image,
            "digest_pinned": self.digest_pinned,
            "argv": list(self.argv),
            "output_sha256": self.output_sha256,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "error": self.error,
        }


def is_digest_pinned(image: str) -> bool:
    """Return True if ``image`` is pinned to an immutable ``@sha256:<64-hex>`` digest."""
    if not isinstance(image, str):
        return False
    return bool(_DIGEST_RE.match(image.strip()))


def validate_container_config(config: ContainerConfig) -> None:
    """Validate container hardening options before building CLI arguments."""
    if config.engine not in SUPPORTED_ENGINES:
        raise ValueError(
            f"unsupported engine '{config.engine}'; expected one of {SUPPORTED_ENGINES}"
        )
    image = (config.image or "").strip()
    if not image or any(ch.isspace() for ch in image):
        raise ValueError(f"invalid container image reference: '{config.image}'")
    if config.strict_digest and not is_digest_pinned(image):
        raise DigestPinError(
            f"strict_digest mode requires an immutable '@sha256:<64-hex>' image digest, got '{image}'"
        )
    if not _CPUS_RE.match(str(config.cpus)):
        raise ValueError(f"invalid cpus limit: '{config.cpus}'")
    if not _SIZE_RE.match(str(config.memory)):
        raise ValueError(f"invalid memory limit: '{config.memory}'")
    if not _SIZE_RE.match(str(config.tmp_size)):
        raise ValueError(f"invalid tmpfs size for /tmp: '{config.tmp_size}'")
    if not _SIZE_RE.match(str(config.home_tmp_size)):
        raise ValueError(f"invalid tmpfs size for /home/grader: '{config.home_tmp_size}'")
    if config.pids_limit <= 0:
        raise ValueError(f"pids_limit must be positive, got {config.pids_limit}")
    if config.timeout_seconds <= 0:
        raise ValueError(f"timeout_seconds must be positive, got {config.timeout_seconds}")
    if not _USER_RE.match(str(config.user)):
        raise ValueError(f"user must be numeric 'uid' or 'uid:gid', got '{config.user}'")
    if config.user.split(":")[0] == "0":
        raise ValueError("refusing to run grader container as root (UID 0)")
    if not config.work_mount.startswith("/") or ":" in config.work_mount:
        raise ValueError(f"invalid container work_mount: '{config.work_mount}'")
    for k, v in config.extra_env.items():
        if not _ENV_KEY_RE.match(k):
            raise ValueError(f"invalid environment variable name: '{k}'")
        if not isinstance(v, str):
            raise ValueError(f"environment variable '{k}' value must be a string")
        if k in HARDENED_ENV and v != HARDENED_ENV[k]:
            raise ValueError(
                f"cannot override hardened env '{k}' (required '{HARDENED_ENV[k]}', got '{v}')"
            )


def build_run_argv(
    work_dir: pathlib.Path,
    command: str,
    config: Optional[ContainerConfig] = None,
) -> List[str]:
    """Build a hardened, deterministic Docker/Podman/OrbStack CLI argv list."""
    cfg = config if config is not None else ContainerConfig()
    validate_container_config(cfg)
    if not command or not command.strip():
        raise ValueError("grader command must be a non-empty string")

    mount_mode = "ro" if cfg.read_only_work else "rw"
    real_work = os.path.realpath(work_dir)

    argv: List[str] = [
        cfg.engine,
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        f"--pids-limit={cfg.pids_limit}",
        f"--memory={cfg.memory}",
        f"--cpus={cfg.cpus}",
        f"--user={cfg.user}",
        "--tmpfs",
        f"/tmp:rw,noexec,nosuid,size={cfg.tmp_size}",
        "--tmpfs",
        f"/home/grader:rw,noexec,nosuid,size={cfg.home_tmp_size}",
    ]

    merged_env: Dict[str, str] = dict(cfg.extra_env)
    merged_env.update(HARDENED_ENV)
    for key in sorted(merged_env.keys()):
        argv.extend(["-e", f"{key}={merged_env[key]}"])

    argv.extend(
        [
            "-v",
            f"{real_work}:{cfg.work_mount}:{mount_mode}",
            "-w",
            cfg.work_mount,
            cfg.image.strip(),
            "/bin/sh",
            "-c",
            f"set -e; {command}",
        ]
    )
    return argv


def detect_engine(engine: str = "docker", *, timeout_seconds: float = 3.0) -> EngineStatus:
    """Detect whether ``docker`` or ``podman`` is installed and its daemon is running.

    Never raises when the binary is absent or the daemon is stopped.
    """
    if engine not in SUPPORTED_ENGINES:
        return EngineStatus(
            engine=engine,
            executable=None,
            available=False,
            daemon_running=False,
            reason=f"unsupported engine '{engine}'",
        )

    exe = shutil.which(engine)
    if exe is None:
        return EngineStatus(
            engine=engine,
            executable=None,
            available=False,
            daemon_running=False,
            reason=f"{engine} executable not found on PATH",
        )

    try:
        proc = subprocess.run(
            [exe, "info", "--format", "{{json .}}"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return EngineStatus(
            engine=engine,
            executable=exe,
            available=True,
            daemon_running=False,
            reason=f"{engine} daemon probe timed out after {timeout_seconds}s",
        )
    except OSError as exc:
        return EngineStatus(
            engine=engine,
            executable=exe,
            available=True,
            daemon_running=False,
            reason=f"{engine} probe failed: {exc}",
        )

    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        msg = detail[0] if detail else f"exit code {proc.returncode}"
        return EngineStatus(
            engine=engine,
            executable=exe,
            available=True,
            daemon_running=False,
            reason=f"{engine} daemon unavailable: {msg}",
        )

    version: Optional[str] = None
    rootless: Optional[bool] = None
    orbstack = False
    try:
        info = json.loads(proc.stdout or "{}")
        if isinstance(info, Mapping):
            raw_ver = info.get("ServerVersion") or (info.get("version") or {}).get("Version")
            if isinstance(raw_ver, str):
                version = raw_ver
            sec = info.get("SecurityOptions")
            if isinstance(sec, list):
                rootless = any("rootless" in str(item).lower() for item in sec)
            host_info = info.get("host")
            if isinstance(host_info, Mapping):
                sec_host = host_info.get("security")
                if isinstance(sec_host, Mapping) and isinstance(sec_host.get("rootless"), bool):
                    rootless = sec_host["rootless"]
            blob = json.dumps(info).lower()
            orbstack = "orbstack" in blob
    except (json.JSONDecodeError, AttributeError, TypeError):
        pass

    return EngineStatus(
        engine=engine,
        executable=exe,
        available=True,
        daemon_running=True,
        version=version,
        rootless=rootless,
        orbstack=orbstack,
        reason=None,
    )


def _decode_output(val: Any) -> str:
    if val is None:
        return ""
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    return str(val)


def _default_subprocess_runner(argv: List[str], timeout_seconds: int) -> Tuple[int, bool, str, str]:
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
        return proc.returncode, False, proc.stdout or "", proc.stderr or ""
    except subprocess.TimeoutExpired as exc:
        out = _decode_output(exc.stdout)
        err = _decode_output(exc.stderr)
        return 124, True, out, err
    except OSError as exc:
        return -1, False, "", str(exc)


def run_container_grade(
    work_dir: pathlib.Path,
    command: str,
    config: Optional[ContainerConfig] = None,
    *,
    dry_run: bool = False,
    runner: Optional[RunnerFn] = None,
) -> GradeResult:
    """Execute (or dry-run) a hardened container grade against ``work_dir``.

    When ``dry_run=True``, validates all hardening rules and returns the exact
    CLI argv without probing or invoking the container daemon.
    """
    cfg = config if config is not None else ContainerConfig()
    argv = build_run_argv(pathlib.Path(work_dir), command, cfg)
    pinned = is_digest_pinned(cfg.image)

    if dry_run:
        return GradeResult(
            ok=True,
            passed=False,
            exit_code=0,
            timed_out=False,
            dry_run=True,
            engine=cfg.engine,
            image=cfg.image.strip(),
            digest_pinned=pinned,
            argv=argv,
        )

    exec_fn = runner if runner is not None else _default_subprocess_runner
    if runner is None:
        status = detect_engine(cfg.engine)
        if not status.available or not status.daemon_running:
            return GradeResult(
                ok=False,
                passed=False,
                exit_code=-1,
                timed_out=False,
                dry_run=False,
                engine=cfg.engine,
                image=cfg.image.strip(),
                digest_pinned=pinned,
                argv=argv,
                error=status.reason or f"{cfg.engine} daemon is not available",
            )

    rc, timed_out, stdout, stderr = exec_fn(argv, cfg.timeout_seconds)
    combined = (stdout + stderr).encode("utf-8", errors="replace")
    digest = hashlib.sha256(combined).hexdigest()
    passed = (rc == 0) and (not timed_out)
    err_msg: Optional[str] = None
    if timed_out:
        err_msg = f"container grading timed out after {cfg.timeout_seconds}s"
    elif rc != 0:
        err_msg = f"container exited with status {rc}"

    return GradeResult(
        ok=passed,
        passed=passed,
        exit_code=rc,
        timed_out=timed_out,
        dry_run=False,
        engine=cfg.engine,
        image=cfg.image.strip(),
        digest_pinned=pinned,
        argv=argv,
        output_sha256=digest,
        stdout=stdout,
        stderr=stderr,
        error=err_msg,
    )


def render_dockerfile(base_image: str = "python:3.12-slim") -> str:
    """Render a minimal rootless non-privileged Linux grader Dockerfile."""
    return (
        "# evalbox — Hermetic Offline Linux Grader Image\n"
        f"FROM {base_image}\n\n"
        "ENV DEBIAN_FRONTEND=noninteractive \\\n"
        "    TZ=UTC \\\n"
        "    LANG=C.UTF-8 \\\n"
        "    LC_ALL=C.UTF-8 \\\n"
        "    PYTHONHASHSEED=0 \\\n"
        "    PYTHONDONTWRITEBYTECODE=1 \\\n"
        "    PIP_NO_CACHE_DIR=1 \\\n"
        "    PIP_DISABLE_PIP_VERSION_CHECK=1\n\n"
        "RUN groupadd -g 10001 grader && \\\n"
        "    useradd -u 10001 -g 10001 -m -d /home/grader -s /bin/sh grader && \\\n"
        "    mkdir -p /work && chown 10001:10001 /work /home/grader\n\n"
        "USER 10001:10001\n"
        "WORKDIR /work\n"
    )
