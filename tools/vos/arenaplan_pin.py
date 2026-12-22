# SPDX-License-Identifier: Apache-2.0
"""The reviewed ArenaPlan import set shared by refresh, offline checks and receipts."""

from pathlib import Path

from vos.receipts import file_digests

REPOSITORY = "https://github.com/symbiogenesis/ArenaPlan"
MANIFEST = "tools/memory-planner/arenaplan.json"
PACKAGE = "tools/arenaplan"
NOTICE = f"{PACKAGE}/NOTICE.md"
MODULES = ("__init__", "_corpus", "_intervals", "_stacks", "adapters", "certificates", "contracts",
           "core", "idealloc", "resources", "structure")
NATIVE = ("interfaces.json", "tflm_checked_plan.h", "tflm_demo.cpp",
          "idealloc/bridge.rs", "certificates/checker_main.cpp")
PROOFS = tuple(f"proofs/MemoryPlanner{name}.v" for name in ("Contracts", "Resources", "Certificates"))
LIBRARY = (tuple(f"{PACKAGE}/{name}.py" for name in MODULES)
           + tuple(f"{PACKAGE}/native/{name}" for name in NATIVE))
SOURCES = LIBRARY + PROOFS


def source_identity(root: Path, *additional: str) -> dict[str, str]:
    """Hash the actual library and the common FreeHold inputs for each planner receipt."""
    return file_digests(root, (MANIFEST, "tools/vos/arenaplan_pin.py", *SOURCES,
                               "tools/vos/memory_planner.py", "tools/vos/memory_planner_json.py",
                               "tools/vos/jsonutil.py", "tools/vos/receipts.py",
                               "tools/vos/proofenv.py", "tools/vos/atomic.py", *additional))
