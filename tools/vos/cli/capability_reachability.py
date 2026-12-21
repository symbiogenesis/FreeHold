# SPDX-License-Identifier: Apache-2.0
"""Report authority from a bounded fixture or retained private copy execution."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from vos.capability_reachability import compare


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py capability-reachability",
                                     description=__doc__)
    parser.add_argument("--copy", action="store_true", help="check retained copy calls and indirect effects")
    parser.add_argument("composition", nargs="?", type=Path, help="synthetic composition expectations (JSON)")
    parser.add_argument("snapshot", nargs="?", type=Path, help="synthetic snapshot with bound composition (JSON)")
    args = parser.parse_args(argv)
    try:
        if args.copy:
            if args.composition or args.snapshot:
                parser.error("--copy takes no fixture paths")
            from vos import copy_authority, corpus

            print(json.dumps(copy_authority.retained(corpus.find_root(Path(__file__).resolve())), indent=2))
            return 0
        if not args.composition or not args.snapshot:
            parser.error("supply COMPOSITION SNAPSHOT or --copy")
        result = compare(args.composition.read_bytes(), args.snapshot.read_bytes())
    except (OSError, ValueError) as exc:
        print(json.dumps({"verdict": "incomplete", "reason": str(exc)}, indent=2))
        return 1
    verdict = "excess-authority" if result.excess else "within-expected-authority"
    if result.surviving_holders is None:
        handoff = "n/a"
    else:
        handoff = "pending" if result.surviving_holders else "no-surviving-holder-observed"
    print(json.dumps({"verdict": verdict, "handoff": handoff, **asdict(result)}, indent=2))
    return int(bool(result.excess or result.surviving_holders))
