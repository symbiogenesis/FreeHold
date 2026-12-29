# SPDX-License-Identifier: Apache-2.0
"""Verify an offline package against a reviewed Git revision and file inventory."""

import hashlib
import json
import re
from collections.abc import Mapping
from pathlib import Path

REPOSITORY = "https://github.com/symbiogenesis/CheriAsm"
REVISION = re.compile(r"[0-9a-f]{40}")
PACKAGE_FILE = re.compile(r"[a-z_][a-z_0-9]*\.py|py\.typed")
REQUIRED_MODULES = frozenset({"__init__.py", "asm.py", "dialect.py", "image.py", "pin.py"})


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError("duplicate key in CheriAsm pin")
    return fields


def verify(tools: Path, *, expected: Mapping[str, object] | None = None) -> str:
    """Verify the package and optionally its pin against a Git snapshot, returning its revision."""
    revision, _ = _verify(tools, expected)
    return revision


def verified_paths(tools: Path) -> tuple[Path, ...]:
    """Verify the offline snapshot and return its pin followed by package files in name order."""
    _, paths = _verify(tools, None)
    return paths


def _verify(tools: Path, expected: Mapping[str, object] | None) -> tuple[str, tuple[Path, ...]]:
    manifest = tools / "cheriasm-pin.json"
    package = tools / "cheriasm"
    if any(path.is_symlink() or path.is_junction() for path in (package, manifest)):
        raise ValueError("CheriAsm source paths must not redirect")
    if not manifest.is_file() or not package.is_dir():
        raise ValueError("expected a CheriAsm package directory and pin file")
    pin: object = json.loads(manifest.read_text(encoding="utf-8"), object_pairs_hook=_unique)
    if not isinstance(pin, dict) or pin.get("repository") != REPOSITORY:
        raise ValueError("invalid CheriAsm source identity")
    revision = pin.get("revision")
    if not isinstance(revision, str) or not REVISION.fullmatch(revision):
        raise ValueError("invalid CheriAsm revision")
    if expected is not None and pin != expected:
        raise ValueError("snapshot does not match the selected Git blobs")
    found: dict[str, str] = {}
    for path in package.iterdir():
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"unexpected CheriAsm redirect: {path}")
        if path.name == "__pycache__" and path.is_dir():
            continue
        if not PACKAGE_FILE.fullmatch(path.name) or not path.is_file():
            raise ValueError(f"unexpected CheriAsm entry: {path}")
        with path.open("rb") as source:
            found[path.name] = hashlib.file_digest(source, "sha256").hexdigest()
    if not REQUIRED_MODULES.issubset(found) or found != pin.get("files"):
        raise ValueError(f"CheriAsm package differs from {revision}")
    return revision, (manifest, *(package / name for name in sorted(found)))
