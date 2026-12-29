# SPDX-License-Identifier: Apache-2.0
"""Authenticate GitFanout's standalone loader before importing the package."""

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


def prepare(root: Path, repo: Path | None = None, *, offline: bool = False,
            activate: bool = False) -> Path:
    root = root.resolve()
    revision, files = read(root)
    directory = root / "out" / "gitfanout" / revision
    loader = directory / "gitfanout" / "bootstrap.py"

    def launch(blob: bytes, source: Path | None) -> Path:
        if digest_bytes(blob) != files["bootstrap.py"]:
            raise ValueError("GitFanout loader differs from the pin")
        module = ModuleType("gitfanout.bootstrap")
        exec(compile(blob, str(loader), "exec"), vars(module))  # noqa: S102 - authenticated bytes only
        return cast(Path, module.prepare(root, source, activate=activate))

    if directory.exists():
        if loader.resolve() != loader or not loader.is_file():
            raise ValueError("missing or redirected GitFanout loader")
        return launch(loader.read_bytes(), None)
    primary = root.parent.parent if root.parent.name == ".worktrees" else root
    with tempfile.TemporaryDirectory() as tmp:
        source = repo or repository(_REPOSITORY, revision, Path(tmp), sibling=primary.parent / "GitFanout",
                                    offline=offline)
        blob = git("-C", str(source), "cat-file", "blob", f"{revision}:src/gitfanout/bootstrap.py")
        return launch(blob, source)


def activate(*, offline: bool = False) -> Path:
    return prepare(Path(__file__).resolve().parents[1], offline=offline, activate=True)
