# SPDX-License-Identifier: Apache-2.0
"""Bind GitFanout to FreeHold's checkout discovery and native build lanes."""

from pathlib import Path

from gitfanout import worktree

from vos import env
from vos.corpus import find_root


def _lane_fields(path: Path) -> tuple[str | None, str | None]:
    if not (path / ".git").exists():
        return None, None
    lane = env.lane_of(path, declared=False)
    return lane, env.lane_root(lane).as_posix()


worktree.configure(find_root=find_root, lane_fields=_lane_fields, git_env=env.git_env)
WorktreeError = worktree.WorktreeError
verify = worktree.verify


def main(argv: list[str] | None = None) -> int:
    return worktree.main(argv, prog="run.py worktree")
