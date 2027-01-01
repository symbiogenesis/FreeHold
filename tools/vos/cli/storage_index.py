# SPDX-License-Identifier: Apache-2.0
"""Compare bounded storage indexes, extent layouts, repair loads and interrupted patrols."""

import argparse
import json
from pathlib import Path

from vos import storage_layout, storage_patrol, storage_placement
from vos.receipts import file_digests
from vos.storage_index import experiment


def _report(root: Path) -> dict[str, object]:
    result = experiment()
    layout = storage_layout.experiment(root)
    placement = storage_placement.experiment()
    patrol = storage_patrol.experiment()
    sources = file_digests(root, (
        "tools/vos/storage_index.py", "tools/vos/cli/storage_index.py",
        "tools/tests/test_storage_index.py", "proofs/JournalIndex.v",
        "docs/implementation/comparisons/storage-index.md",
        "tools/vos/storage_layout.py", "tools/tests/test_storage_layout.py",
        "tools/vos/storage_placement.py", "tools/tests/test_storage_placement.py",
        "tools/vos/storage_patrol.py", "tools/tests/test_storage_patrol.py",
        "docs/implementation/storage-recovery-policy.md", *storage_layout.HEADER_PATHS,
    ))
    if layout["inputs_sha256"] != {name: sources[name] for name in storage_layout.HEADER_PATHS}:
        raise ValueError("typed storage declarations changed during capture")
    result.update(extent_layout=layout, repair_placement=placement, patrol=patrol,
                  sources_sha256=sources)
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py storage-index", description=__doc__)
    parser.add_argument("--json", action="store_true", help="print reproducible measurements and source identities")
    args = parser.parse_args(argv)
    root = Path(__file__).resolve().parents[3]
    try:
        result = _report(root)
    except (AssertionError, OSError, ValueError) as error:
        print(f"FAIL storage-index: {error}")
        return 1
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"ok storage-index: {result['exhaustive_streams']} exhaustive streams, "
              f"{result['crash_checks']} crash/recovery checks, "
              "typed overwrite, physical retention, parity and patrol controls")
        print(json.dumps(result["budget_dispositions"]))
        print("Retain the incumbent pending target qualification. See --json for per-case results.")
    return 0 if result["passed"] else 1
