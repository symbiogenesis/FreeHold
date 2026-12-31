# SPDX-License-Identifier: Apache-2.0
"""Report authority from a bounded fixture or retained copy and retirement observations."""

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from vos.capability_reachability import compare, query_range


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py capability-reachability",
                                     description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--copy", action="store_true", help="check retained copy calls and indirect effects")
    mode.add_argument("--retirement", action="store_true", help="follow the kernel's old and fresh loads")
    mode.add_argument("--supervisor", action="store_true", help="walk dispatch and interrupted supervisor grants")
    mode.add_argument("--range", dest="bounds", nargs=2, metavar=("START", "END"), type=lambda s: int(s, 0),
                      help="list direct holders on [START, END) in decimal or 0x notation")
    parser.add_argument("--after", nargs=2, type=Path, metavar=("COMPOSITION", "SNAPSHOT"),
                        help="compare --range against a second stop with the same principals")
    parser.add_argument("composition", nargs="?", type=Path, help="synthetic composition expectations (JSON)")
    parser.add_argument("snapshot", nargs="?", type=Path, help="synthetic snapshot with bound composition (JSON)")
    args = parser.parse_args(argv)
    if args.after and not args.bounds:
        parser.error("--after requires --range")
    try:
        if args.copy or args.retirement or args.supervisor:
            if args.composition or args.snapshot:
                parser.error("--copy, --retirement and --supervisor take no fixture paths")
            from vos import corpus

            if args.copy:
                from vos.copy_authority import retained
            elif args.supervisor:
                from vos.capability_reachability_stops import retained
            else:
                from vos.capability_reachability_retirement import retained

            print(json.dumps(retained(corpus.find_root(Path(__file__).resolve())), indent=2))
            return 0
        if not args.composition or not args.snapshot:
            parser.error("supply COMPOSITION SNAPSHOT, --copy, --retirement or --supervisor")
        composition, snapshot = args.composition.read_bytes(), args.snapshot.read_bytes()
        if args.bounds:
            after = None if not args.after else (args.after[0].read_bytes(), args.after[1].read_bytes())
            report = query_range(composition, snapshot, tuple(args.bounds), after=after)
            stops = [stop for stop in (report.before, report.after) if stop is not None]
            mismatch = any(stop.slots and stop.slots.mismatches for stop in stops)
            pending = any(stop.surviving_holders for stop in stops)
            verdict = "excess-authority" if report.excess else "within-expected-authority"
            if mismatch:
                verdict = "slot-mismatch"
            print(json.dumps({"verdict": verdict, **asdict(report)}, indent=2))
            return int(report.excess or pending or mismatch)
        result = compare(composition, snapshot)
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
