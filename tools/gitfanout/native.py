# SPDX-License-Identifier: Apache-2.0
# Adapted from FreeHold and HoldFast by Edward Miller. See NOTICE for provenance.
"""Move outputs under nonblocking native locks selected by the application."""

import contextlib
import os
import sys
from collections.abc import Callable
from pathlib import Path

from .retire import RetirementError, _lexists, _plain


def _names_now(path: Path) -> tuple[int, int] | None:
    """The file a selected lock path names now, or None once it is gone."""
    try:
        status = path.lstat()
    except FileNotFoundError, NotADirectoryError:
        return None
    return status.st_dev, status.st_ino


def move_locked(
    targets: list[tuple[Path, Path]],
    select_locks: Callable[[], set[Path]],
) -> None:
    """Keep every selected lock open while renaming outputs on the same filesystem.

    Each source must itself be one of the selected locks. The caller also selects
    any adjacent or nested producer locks. A hard-linked lock needs one descriptor
    owner regardless of how many names it has. Repeating selection under lock
    detects changed names and replaced inodes. Producers must stay stopped through
    retirement, since an uncoordinated writer can still race the final rename.
    """
    if sys.platform == "win32":
        raise RetirementError("native output retention must run through the guest")
    import fcntl

    lock_paths = select_locks()
    for before, after in targets:
        _plain(before)
        _plain(after)
        if before not in lock_paths or before.is_mount() or _lexists(after):
            raise RetirementError(
                f"native output or retained destination needs review: {before}, {after}"
            )
    with contextlib.ExitStack() as stack:
        opened: dict[Path, tuple[int, int]] = {}
        held: set[tuple[int, int]] = set()
        for path in sorted(lock_paths):
            _plain(path)
            if path.is_symlink() or path.is_junction():
                raise RetirementError(f"lock redirects: {path}")
            if not path.is_file() and not path.is_dir():
                raise RetirementError(f"native output is not a regular file or directory: {path}")
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                stack.callback(os.close, fd)
                status = os.fstat(fd)
                opened[path] = status.st_dev, status.st_ino
                if opened[path] not in held:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    held.add(opened[path])
            except BlockingIOError as exc:
                raise RetirementError(f"native output lock is active: {path}") from exc
            except OSError as exc:
                raise RetirementError(
                    f"native output lock cannot be taken: {path} "
                    f"({exc.strerror or exc}; {len(lock_paths)} locks needed)"
                ) from exc
        again = select_locks()
        changed = (lock_paths ^ again) | {
            path for path in lock_paths & again if _names_now(path) != opened[path]
        }
        if changed:
            raise RetirementError(
                "native output locks changed while retirement took them: "
                + ", ".join(str(path) for path in sorted(changed))
            )
        for before, after in targets:
            _plain(before)
            _plain(after)
            if _names_now(before) != opened[before] or _lexists(after):
                raise RetirementError(
                    f"native output or retained destination changed: {before}, {after}"
                )
            try:
                after.parent.mkdir(parents=True, exist_ok=True)
                before.rename(after)
            except OSError as exc:
                raise RetirementError(
                    f"native output cannot be moved: {before} -> {after} ({exc.strerror or exc})"
                ) from exc
