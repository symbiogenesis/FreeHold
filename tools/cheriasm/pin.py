# SPDX-License-Identifier: Apache-2.0
"""Verify an offline package against a reviewed Git revision and file inventory."""

import hashlib
import json
import re
from pathlib import Path

REPOSITORY = "https://github.com/symbiogenesis/CheriAsm"


def verify(tools: Path) -> str:
    """Return the pinned revision, rejecting changed, missing or additional files."""
    manifest = tools / "cheriasm-pin.json"
    package = tools / "cheriasm"
    if any(path.is_symlink() or path.is_junction() for path in (package, manifest)):
        raise ValueError("CheriAsm source paths must not redirect")
    pin = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(pin, dict) or pin.get("repository") != REPOSITORY:
        raise ValueError("invalid CheriAsm source identity")
    revision = pin.get("revision")
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("invalid CheriAsm revision")
    found: dict[str, str] = {}
    for path in package.iterdir():
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"unexpected CheriAsm redirect: {path}")
        if path.name == "__pycache__" and path.is_dir():
            continue
        if path.suffix != ".py" or not path.is_file():
            raise ValueError(f"unexpected CheriAsm entry: {path}")
        found[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    if not found or found != pin.get("files"):
        raise ValueError(f"CheriAsm package differs from {revision}")
    return revision
