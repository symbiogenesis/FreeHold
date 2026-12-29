# SPDX-License-Identifier: Apache-2.0
"""Authenticate GitFanout's standalone loader before importing the package."""

import os
import re
import subprocess
import tempfile
from pathlib import Path
from types import ModuleType
from typing import cast

from vos.git_source import git, read_pin, repository
from vos.receipts import digest_bytes

_REPOSITORY = "https://github.com/symbiogenesis/GitFanout"


def read(root: Path) -> tuple[str, dict[str, str]]:
    """Read the source identity without activating GitFanout."""
    return read_pin(root / "tools/gitfanout-pin.json", _REPOSITORY, {"__init__.py", "bootstrap.py"})


def _require_git() -> None:
    """Check Git before locating a source for the authenticated loader."""
    requirement = "Git 2.53 or newer is required to prepare GitFanout"
    try:
        version = git("version").decode("ascii", errors="replace").strip()
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        raise ValueError(f"{requirement}, could not check Git: {exc}") from exc
    match = re.fullmatch(r"git version ([0-9]+)\.([0-9]+)(?:\.[0-9]+(?:[.+~-]\S+)?)?(?: .+)?", version)
    if (not match or (int(match[1]), int(match[2])) < (2, 53)
            or re.match(r"git version 2\.53\.0[.~-]rc", version)):
        raise ValueError(f"{requirement}, found {version!r}")


def prepare(root: Path, repo: Path | None = None, *, offline: bool = False,
            activate: bool = False) -> Path:
    root = root.resolve()
    revision, files = read(root)
    primary = root.parent.parent if root.parent.name == ".worktrees" else root
    cache = Path("out/gitfanout") / revision
    directory = root / cache
    seed = None
    if (root != primary and not directory.exists() and repo is None
            and not os.environ.get("GITFANOUT_REPO", "") and (primary / cache).exists()):
        seed = primary
        directory = primary / cache
    loader = directory / "gitfanout" / "bootstrap.py"

    def launch(blob: bytes, source: Path | None) -> Path:
        if digest_bytes(blob) != files["bootstrap.py"]:
            raise ValueError("GitFanout loader differs from the pin")
        module = ModuleType("gitfanout.bootstrap")
        exec(compile(blob, str(loader), "exec"), vars(module))  # noqa: S102 - authenticated bytes only
        return cast(Path, module.prepare(root, source, seed=seed, activate=activate))

    if directory.exists():
        if loader.resolve() != loader or not loader.is_file():
            raise ValueError("missing or redirected GitFanout loader")
        return launch(loader.read_bytes(), None)
    _require_git()
    with tempfile.TemporaryDirectory() as tmp:
        source = repo or repository(_REPOSITORY, revision, Path(tmp), sibling=primary.parent / "GitFanout",
                                    offline=offline)
        blob = git("-C", str(source), "cat-file", "blob", f"{revision}:src/gitfanout/bootstrap.py")
        return launch(blob, source)


def activate(*, offline: bool = False) -> Path:
    return prepare(Path(__file__).resolve().parents[1], offline=offline, activate=True)
