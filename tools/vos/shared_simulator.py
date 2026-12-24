# SPDX-License-Identifier: Apache-2.0
"""Validate a focused simulator against its producer checkout and the consuming checkout."""

import os
import sys
from pathlib import Path

from vos import receipts, simulator_build, toolenv
from vos.jsonc import Json


def read(root: Path, simulator: Path, receipt: Path, build_source: Path | None = None) -> dict[str, Json]:
    """Check the complete build, then independently match the consumer model and profile."""
    root = root.resolve()
    producer = (build_source or root).resolve()
    if producer == root:
        return simulator_build.read(root, simulator, receipt)

    # Only the per-worktree virtual environment changes. Never adopt search paths from the receipt.
    original = os.environ["PATH"]
    consumer_bin = str(toolenv.environment(root, sys.platform) / "bin")
    producer_bin = str(toolenv.environment(producer, sys.platform) / "bin")
    try:
        os.environ["PATH"] = os.pathsep.join(producer_bin if item == consumer_bin else item
                                             for item in original.split(os.pathsep))
        checked = simulator_build.read(producer, simulator, receipt)
    finally:
        os.environ["PATH"] = original
    identity = checked["identity"]
    if (not isinstance(identity, dict) or identity["model_inputs"] != receipts.inputs(root, "model")
            or identity["profile_sha256"] != receipts.digest(root / "model/config/verifiedos.json")):
        raise ValueError("shared simulator differs from the consumer model or profile")
    return checked
