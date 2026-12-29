# SPDX-License-Identifier: Apache-2.0
"""Validate a MarkGuard source snapshot offline, including its Git index membership."""

import hashlib
import json
import os
import re
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import TypeGuard

REPOSITORY = "https://github.com/symbiogenesis/MarkGuard"
REVISION = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")
REQUIRED = frozenset({"__init__.py", "__main__.py", "pin.py"})


def is_module(name: str) -> bool:
    """Only flat, portable Python module names can appear in the snapshot."""
    return (
        re.fullmatch(r"[a-z_][a-z_0-9]*\.py", name) is not None
        and re.fullmatch(r"(?:con|aux|prn|nul|(?:com|lpt)[1-9])\.py", name) is None
    )


def paths(tools: Path) -> tuple[Path, Path]:
    """Refuse redirected package and pin paths, including dangling links."""
    package = tools / "markguard"
    manifest = tools / "markguard-pin.json"
    if not tools.is_dir():
        raise ValueError(f"expected an existing tools directory: {tools}")
    for path in (*tools.parents, tools, package, manifest):
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"unexpected redirect in MarkGuard snapshot: {path}")
    return package, manifest


def _unique(fields: list[tuple[str, object]]) -> dict[str, object]:
    table = dict(fields)
    if len(fields) != len(table):
        raise ValueError("duplicate key in MarkGuard pin")
    return table


def _pin_fields(value: object) -> TypeGuard[dict[str, object]]:
    return isinstance(value, dict) and value.keys() == {"repository", "revision", "files"}


def verify(tools: Path, *, expected: Mapping[str, object] | None = None) -> None:
    """Check identity, membership and contents, optionally against a trusted source pin."""
    package, manifest = paths(tools)
    if not manifest.is_file() or not package.is_dir():
        raise ValueError("expected a MarkGuard package and pin file")
    pin: object = json.loads(manifest.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    if not _pin_fields(pin):
        raise ValueError("invalid MarkGuard pin fields")
    revision = pin["revision"]
    if (
        pin["repository"] != REPOSITORY
        or not isinstance(revision, str)
        or not REVISION.fullmatch(revision)
    ):
        raise ValueError("invalid MarkGuard source identity")
    if expected is not None and expected != pin:
        raise ValueError("MarkGuard pin differs from the selected Git revision or blobs")

    files: dict[str, str] = {}
    for path in sorted(package.iterdir()):
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"unexpected redirect in MarkGuard snapshot: {path}")
        if path.name == "__pycache__" and path.is_dir():
            continue
        if not is_module(path.name) or not path.is_file():
            raise ValueError(f"unexpected MarkGuard package entry: {path}")
        with path.open("rb") as source:
            files[path.name] = hashlib.file_digest(source, "sha256").hexdigest()
    if not REQUIRED.issubset(files) or files != pin["files"]:
        raise ValueError(f"MarkGuard package differs from pin at {revision}")


def verify_index(tools: Path, tracked: Iterable[str]) -> None:
    """Also check that the root-relative tracked paths include exactly this snapshot."""
    verify(tools)
    package = tools / "markguard"
    prefix = f"{tools.name}/markguard/"
    manifest = f"{tools.name}/markguard-pin.json"
    indexed = {path for path in tracked if path.startswith(prefix) or path == manifest}
    expected = {prefix + path.name for path in package.iterdir() if path.name != "__pycache__"}
    expected.add(manifest)
    if indexed != expected:
        raise ValueError(f"MarkGuard index membership differs: {sorted(indexed ^ expected)}")


def git_environment() -> dict[str, str]:
    """Keep child Git and REUSE processes bound to the selected checkout."""
    # A caller running in a Git hook may have a different checkout or index selected.
    env = os.environ.copy()
    for name in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        "GIT_NAMESPACE",
    ):
        env.pop(name, None)
    env["GIT_NO_LAZY_FETCH"] = "1"
    return env
