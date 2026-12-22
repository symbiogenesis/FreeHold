# SPDX-License-Identifier: Apache-2.0
"""The reviewed ArenaPlan import set shared by refresh, offline checks and receipts."""

from pathlib import Path

from vos.receipts import file_digests

REPOSITORY = "https://github.com/symbiogenesis/ArenaPlan"
MANIFEST = "tools/memory-planner/arenaplan.json"
PACKAGE = "tools/arenaplan"
NOTICE = f"{PACKAGE}/NOTICE.md"
MODULES = ("__init__", "_corpus", "_intervals", "_stacks", "contracts", "core", "resources", "structure")
SOURCES = tuple(f"{PACKAGE}/{name}.py" for name in MODULES)


def source_identity(root: Path, *additional: str) -> dict[str, str]:
    """Hash the actual library and the common FreeHold inputs for each planner receipt."""
    return file_digests(root, (MANIFEST, "tools/vos/arenaplan_pin.py", *SOURCES,
                               "tools/vos/memory_planner.py", "tools/vos/memory_planner_json.py",
                               "tools/vos/jsonutil.py", "tools/vos/receipts.py",
                               "tools/vos/proofenv.py", "tools/vos/atomic.py", *additional))
