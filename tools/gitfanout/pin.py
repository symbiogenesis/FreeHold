# SPDX-License-Identifier: Apache-2.0
"""Verify a vendored GitFanout package without a network or a second checkout."""

import hashlib
import re
from pathlib import Path

from .atomic import read_json

REPOSITORY = "https://github.com/symbiogenesis/GitFanout"


def verify(tools: Path) -> None:
    manifest = read_json(tools / "gitfanout-pin.json")
    revision = manifest.get("revision")
    if (manifest.get("repository") != REPOSITORY or not isinstance(revision, str)
            or not re.fullmatch(r"[0-9a-f]{40}", revision)):
        raise ValueError("invalid GitFanout source identity")
    package = tools / "gitfanout"
    if package.is_symlink() or package.is_junction():
        raise ValueError("GitFanout package must not redirect")
    found: dict[str, str] = {}
    for path in sorted(package.iterdir()):
        if path.is_junction() or path.is_symlink():
            raise ValueError(f"unexpected redirect: {path}")
        if path.name == "__pycache__" and path.is_dir():
            continue
        if path.suffix != ".py" or not path.is_file():
            raise ValueError(f"unexpected GitFanout package entry: {path}")
        found[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    if not found or found != manifest.get("files"):
        raise ValueError(f"GitFanout package differs from {revision}, review and sync upstream")
