# SPDX-License-Identifier: Apache-2.0
"""Export or compare offline HoldFast interface inputs against their local owners."""

import argparse
import json
import sys

from vos import corpus, holdfast_interfaces


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run.py holdfast-interfaces", description=__doc__)
    parser.add_argument("operation", choices=("export", "check", "compare"))
    parser.add_argument("workspace", help="checkout-relative out/<workspace> directory, fresh for export")
    parser.add_argument("--lock", help="compare the returned freehold@v1 lock under out/")
    parser.add_argument("--report", help="compare the check-freehold-interfaces JSON report under out/")
    parser.add_argument("--client-lock", help="also compare the review@v1 lock under out/")
    parser.add_argument("--client-report", help="compare the review client's Safe assurance report under out/")
    args = parser.parse_args(argv)
    comparison = None
    client = None
    if args.operation == "compare":
        if not args.lock or not args.report:
            parser.error("compare requires both --lock and --report")
        comparison = (args.lock, args.report)
        if args.client_lock is not None or args.client_report is not None:
            if not args.client_lock or not args.client_report:
                parser.error("client comparison requires both --client-lock and --client-report")
            client = (args.client_lock, args.client_report)
    elif any(value is not None for value in (args.lock, args.report, args.client_lock, args.client_report)):
        parser.error("only compare accepts locks and reports")
    try:
        report = holdfast_interfaces.run(corpus.find_root(), args.workspace,
                                         check=args.operation != "export", comparison=comparison, client=client)
    except (OSError, ValueError, RecursionError) as error:
        print(f"FAIL holdfast-interfaces: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0
