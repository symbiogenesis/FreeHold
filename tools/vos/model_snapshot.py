# SPDX-License-Identifier: Apache-2.0
"""Check hosted simulator snapshots shared by target consumers."""

import json
import re
from pathlib import Path
from typing import Any

from vos import jsonutil, receipts


def read(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_bytes(), object_pairs_hook=jsonutil.unique_object)
    if not isinstance(value, dict):
        raise TypeError(f"expected a JSON object in {path}")
    return value


def model_snapshot(folder: Path, revision: str, machine: str, repository: str) -> dict[str, Any]:
    """Check the entire unpacked snapshot before invoking its executable."""
    record = read(folder / "snapshot.json")
    if (record.get("architecture") != machine or record.get("revision") != revision
            or re.fullmatch(re.escape(repository) + r"/actions/runs/[1-9]\d*", record["run_url"]) is None):
        raise ValueError("expected a hosted model snapshot for this repository, revision and architecture")
    files = {}
    for path in folder.rglob("*"):
        if path.is_symlink():
            raise ValueError("indirect model snapshot entry")
        if path.is_file() and path != folder / "snapshot.json":
            files[path.relative_to(folder).as_posix()] = receipts.digest(path)
    if (not {"model-build.json", "model-build.log", "sail_riscv_sim", "system-libraries.json"} <= files.keys()
            or files != record["files"]):
        raise ValueError("model snapshot file inventory differs")
    return record
