"""Workspace hygiene and symlink-safe overlay utilities for benchmark grading.

Scrubs artifacts that can tamper with grader execution (``.git``,
``sitecustomize.py``, ``usercustomize.py``, ``*.pth``, ``__pycache__``) and
clears declared ``clean_paths_before_overlay`` targets while blocking symlink
and parent-directory traversal escapes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import ntpath
import os
import pathlib
import shutil
import stat
from typing import Any, List, Optional, Sequence, Tuple

__all__ = [
    "HygieneError",
    "ScrubReport",
    "DEFAULT_SCRUB_NAMES",
    "DEFAULT_SCRUB_GLOBS",
    "is_within_root",
    "validate_safe_rel_path",
    "scrub_workspace",
    "overlay_tree_lstat_safe",
]

DEFAULT_SCRUB_NAMES: Tuple[str, ...] = (
    ".git",
    "sitecustomize.py",
    "usercustomize.py",
    "__pycache__",
)

DEFAULT_SCRUB_GLOBS: Tuple[str, ...] = ("*.pth",)


class HygieneError(ValueError):
    """Raised when workspace hygiene detects a traversal or symlink escape."""


@dataclass
class ScrubReport:
    """Summary of workspace scrubbing actions."""

    work_dir: str
    scrubbed_paths: List[str] = field(default_factory=list)
    skipped_missing: List[str] = field(default_factory=list)
    escape_symlinks_removed: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    @property
    def removed_count(self) -> int:
        return len(self.scrubbed_paths) + len(self.escape_symlinks_removed)

    def to_dict(self) -> dict[str, Any]:
        return {
            "work_dir": self.work_dir,
            "removed_count": self.removed_count,
            "scrubbed_paths": list(self.scrubbed_paths),
            "skipped_missing": list(self.skipped_missing),
            "escape_symlinks_removed": list(self.escape_symlinks_removed),
            "warnings": list(self.warnings),
        }


def _force_remove_readonly(func: Any, path: str, exc_info: Any) -> None:
    """Clear read-only bits (common inside ``.git/objects`` on Windows) and retry."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        raise


def _remove_reparse_entry(path: pathlib.Path) -> None:
    """Remove a symlink or Windows directory junction without following it."""
    st = os.lstat(path)
    if stat.S_ISDIR(st.st_mode):
        try:
            os.rmdir(path)
        except OSError:
            os.unlink(path)
    else:
        try:
            os.unlink(path)
        except OSError:
            os.rmdir(path)


def _remove_entry_nofollow(path: pathlib.Path) -> None:
    """Remove a file, symlink, junction, or directory tree without following symlinks."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode) or _is_symlink_or_junction(path):
        _remove_reparse_entry(path)
    elif stat.S_ISDIR(st.st_mode):
        shutil.rmtree(path, onerror=_force_remove_readonly)
    else:
        try:
            os.unlink(path)
        except PermissionError:
            os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
            os.unlink(path)


def _norm_case(path_str: str) -> str:
    return os.path.normcase(os.path.realpath(path_str))


def is_within_root(path: pathlib.Path, root: pathlib.Path) -> bool:
    """Return True if ``path`` resolves strictly inside or equal to ``root``."""
    real_root = _norm_case(str(root))
    real_target = _norm_case(str(path))
    try:
        return os.path.commonpath([real_root, real_target]) == real_root
    except ValueError:
        # Different drives on Windows.
        return False


def _is_strictly_within_root(path: pathlib.Path, root: pathlib.Path) -> bool:
    real_root = _norm_case(str(root))
    real_target = _norm_case(str(path))
    if real_target == real_root:
        return False
    try:
        return os.path.commonpath([real_root, real_target]) == real_root
    except ValueError:
        return False


def _is_symlink_or_junction(path: pathlib.Path) -> bool:
    """Detect POSIX/Windows symlinks and Windows NTFS junctions."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    file_attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (file_attrs & reparse_flag))


def _check_ancestors_no_symlink_escape(root: pathlib.Path, candidate: pathlib.Path) -> None:
    """Ensure no intermediate path component under ``root`` is a symlink escaping ``root``."""
    real_root = pathlib.Path(os.path.realpath(root))
    rel = candidate.relative_to(root)
    current = root
    for part in rel.parts:
        current = current / part
        if not os.path.lexists(current):
            break
        if _is_symlink_or_junction(current):
            if not is_within_root(current, real_root):
                raise HygieneError(
                    f"symlink traversal escape blocked at '{rel.as_posix()}': points outside workspace root"
                )
            # Even an internal symlink as a parent component of a clean path is risky; block it.
            if current != candidate:
                raise HygieneError(
                    f"symlink parent component blocked while resolving '{rel.as_posix()}'"
                )


def validate_safe_rel_path(root: pathlib.Path, rel_path: str) -> pathlib.Path:
    """Validate that ``rel_path`` is a safe relative path strictly inside ``root``.

    Rejects empty strings, null bytes, absolute paths, Windows drive prefixes,
    ``..`` traversal segments, root-targeting paths (``.``), and any symlink
    escaping ``root`` (or symlink parent component).
    """
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise HygieneError("clean path must be a non-empty relative path string")
    if "\x00" in rel_path:
        raise HygieneError("clean path contains null byte")

    normalized = rel_path.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("~"):
        raise HygieneError(f"absolute or home-relative path rejected: '{rel_path}'")

    # Block Windows drive prefixes such as "C:" or "C:/foo".
    drive, _ = ntpath.splitdrive(rel_path)
    if drive:
        raise HygieneError(f"drive-qualified path rejected: '{rel_path}'")

    parts = [p for p in normalized.split("/") if p not in ("", ".")]
    if not parts:
        raise HygieneError(f"refusing to target workspace root directly: '{rel_path}'")
    if any(p == ".." for p in parts):
        raise HygieneError(f"parent-directory traversal rejected: '{rel_path}'")

    real_root = pathlib.Path(os.path.realpath(root))
    candidate = root.joinpath(*parts)

    _check_ancestors_no_symlink_escape(root, candidate)

    if os.path.lexists(candidate):
        if _is_symlink_or_junction(candidate) and not is_within_root(candidate, real_root):
            raise HygieneError(f"symlink escape rejected at '{rel_path}'")
    if not _is_strictly_within_root(candidate, real_root) and not _is_symlink_or_junction(candidate):
        raise HygieneError(f"resolved path escapes workspace root: '{rel_path}'")

    return candidate


def _matches_scrub_target(
    name: str,
    *,
    remove_dot_git: bool,
    remove_python_hooks: bool,
    remove_pycache: bool,
    extra_names: Sequence[str],
    extra_globs: Sequence[str],
) -> bool:
    if remove_dot_git and name == ".git":
        return True
    if remove_pycache and name == "__pycache__":
        return True
    if remove_python_hooks:
        if name in ("sitecustomize.py", "usercustomize.py"):
            return True
        for pattern in DEFAULT_SCRUB_GLOBS:
            if fnmatch.fnmatch(name, pattern):
                return True
    if name in extra_names:
        return True
    for pattern in extra_globs:
        if fnmatch.fnmatch(name, pattern):
            return True
    return False


def scrub_workspace(
    work_dir: pathlib.Path,
    *,
    clean_paths_before_overlay: Sequence[str] = (),
    remove_dot_git: bool = True,
    remove_python_hooks: bool = True,
    remove_pycache: bool = True,
    extra_scrub_names: Sequence[str] = (),
    extra_scrub_globs: Sequence[str] = (),
    fail_on_escape_symlink: bool = True,
) -> ScrubReport:
    """Scrub unsafe artifacts and declared pre-overlay paths from ``work_dir``.

    Parameters
    ----------
    work_dir:
        Target workspace directory to sanitize.
    clean_paths_before_overlay:
        Relative file or directory paths to delete before overlaying hidden
        grader fixtures. Traversal and symlink escapes always raise
        :class:`HygieneError`.
    remove_dot_git:
        Remove ``.git`` directories/files anywhere in ``work_dir``.
    remove_python_hooks:
        Remove ``sitecustomize.py``, ``usercustomize.py``, and ``*.pth`` files.
    remove_pycache:
        Remove ``__pycache__`` directories.
    fail_on_escape_symlink:
        If True (default), raise :class:`HygieneError` when a symlink inside
        ``work_dir`` resolves outside ``work_dir``. If False, unlink the
        escaping symlink without following it and record it in the report.
    """
    work_dir = pathlib.Path(work_dir)
    if not work_dir.is_dir():
        raise HygieneError(f"workspace directory does not exist: '{work_dir}'")
    if _is_symlink_or_junction(work_dir):
        raise HygieneError(f"workspace root itself must not be a symlink: '{work_dir}'")

    real_root = pathlib.Path(os.path.realpath(work_dir))
    report = ScrubReport(work_dir=str(real_root))

    # 1. Validate ALL declared clean_paths_before_overlay before deleting anything.
    validated_clean: List[Tuple[str, pathlib.Path]] = []
    for raw in clean_paths_before_overlay:
        validated_clean.append((raw, validate_safe_rel_path(work_dir, raw)))

    # 2. Delete validated declared paths without following symlinks.
    for raw, target in validated_clean:
        if os.path.lexists(target):
            if _is_symlink_or_junction(target) and not is_within_root(target, real_root):
                raise HygieneError(f"symlink escape blocked at '{raw}'")
            rel_str = target.relative_to(work_dir).as_posix()
            _remove_entry_nofollow(target)
            report.scrubbed_paths.append(rel_str)
        else:
            report.skipped_missing.append(raw.replace("\\", "/"))

    # 3. Walk workspace without following symlinks to scrub hooks, .git, __pycache__, and escape symlinks.
    for current_root, dirs, files in os.walk(work_dir, topdown=True, followlinks=False):
        cur_path = pathlib.Path(current_root)

        kept_dirs: List[str] = []
        for dname in sorted(dirs):
            dpath = cur_path / dname
            rel_str = dpath.relative_to(work_dir).as_posix()
            if _is_symlink_or_junction(dpath):
                if not is_within_root(dpath, real_root):
                    if fail_on_escape_symlink:
                        raise HygieneError(
                            f"symlink traversal escape detected at '{rel_str}': target outside workspace"
                        )
                    _remove_entry_nofollow(dpath)
                    report.escape_symlinks_removed.append(rel_str)
                    continue
                if _matches_scrub_target(
                    dname,
                    remove_dot_git=remove_dot_git,
                    remove_python_hooks=remove_python_hooks,
                    remove_pycache=remove_pycache,
                    extra_names=extra_scrub_names,
                    extra_globs=extra_scrub_globs,
                ):
                    _remove_entry_nofollow(dpath)
                    report.scrubbed_paths.append(rel_str)
                continue

            if _matches_scrub_target(
                dname,
                remove_dot_git=remove_dot_git,
                remove_python_hooks=remove_python_hooks,
                remove_pycache=remove_pycache,
                extra_names=extra_scrub_names,
                extra_globs=extra_scrub_globs,
            ):
                _remove_entry_nofollow(dpath)
                report.scrubbed_paths.append(rel_str)
            else:
                kept_dirs.append(dname)
        dirs[:] = kept_dirs

        for fname in sorted(files):
            fpath = cur_path / fname
            rel_str = fpath.relative_to(work_dir).as_posix()
            if _is_symlink_or_junction(fpath):
                if not is_within_root(fpath, real_root):
                    if fail_on_escape_symlink:
                        raise HygieneError(
                            f"symlink traversal escape detected at '{rel_str}': target outside workspace"
                        )
                    _remove_entry_nofollow(fpath)
                    report.escape_symlinks_removed.append(rel_str)
                    continue

            if _matches_scrub_target(
                fname,
                remove_dot_git=remove_dot_git,
                remove_python_hooks=remove_python_hooks,
                remove_pycache=remove_pycache,
                extra_names=extra_scrub_names,
                extra_globs=extra_scrub_globs,
            ):
                _remove_entry_nofollow(fpath)
                report.scrubbed_paths.append(rel_str)

    report.scrubbed_paths.sort()
    report.escape_symlinks_removed.sort()
    return report


def overlay_tree_lstat_safe(
    src: pathlib.Path,
    dst: pathlib.Path,
    *,
    skip_names: Sequence[str] = (".git", "__pycache__"),
) -> List[str]:
    """Overlay ``src`` onto ``dst`` safely using ``lstat`` without following symlinks.

    Rejects any symlink inside ``src`` or any destination symlink escaping ``dst``.
    Returns the sorted list of overlaid POSIX relative paths.
    """
    src = pathlib.Path(src)
    dst = pathlib.Path(dst)
    if not src.is_dir():
        raise HygieneError(f"overlay source directory does not exist: '{src}'")
    if not dst.is_dir():
        raise HygieneError(f"overlay destination directory does not exist: '{dst}'")

    real_dst = pathlib.Path(os.path.realpath(dst))
    skip_set = set(skip_names)
    overlaid: List[str] = []

    def _copy_dir(s_dir: pathlib.Path, d_dir: pathlib.Path) -> None:
        for name in sorted(os.listdir(s_dir)):
            if name in skip_set:
                continue
            s_item = s_dir / name
            d_item = d_dir / name
            rel = s_item.relative_to(src).as_posix()
            s_st = os.lstat(s_item)
            if stat.S_ISLNK(s_st.st_mode) or _is_symlink_or_junction(s_item):
                raise HygieneError(f"symlinks are forbidden in overlay source: '{rel}'")

            if os.path.lexists(d_item):
                d_st = os.lstat(d_item)
                if stat.S_ISLNK(d_st.st_mode) or _is_symlink_or_junction(d_item):
                    if not is_within_root(d_item, real_dst):
                        raise HygieneError(
                            f"destination symlink escape blocked during overlay: '{rel}'"
                        )
                    _remove_reparse_entry(d_item)

            if stat.S_ISDIR(s_st.st_mode):
                if os.path.lexists(d_item):
                    d_st = os.lstat(d_item)
                    if not stat.S_ISDIR(d_st.st_mode):
                        os.unlink(d_item)
                        os.mkdir(d_item, 0o700)
                else:
                    os.mkdir(d_item, 0o700)
                _copy_dir(s_item, d_item)
            else:
                if os.path.lexists(d_item):
                    d_st = os.lstat(d_item)
                    if stat.S_ISDIR(d_st.st_mode) and not (
                        stat.S_ISLNK(d_st.st_mode) or _is_symlink_or_junction(d_item)
                    ):
                        shutil.rmtree(d_item, onerror=_force_remove_readonly)
                    else:
                        _remove_entry_nofollow(d_item)
                shutil.copy2(s_item, d_item, follow_symlinks=False)
                overlaid.append(rel)

    _copy_dir(src, dst)
    overlaid.sort()
    return overlaid
