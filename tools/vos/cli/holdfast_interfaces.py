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
    parser.add_argument("--client-build", help="bind the client's own claims to its build-package --linked-proofs report")
    parser.add_argument("--client-bundle", help="compare the linked Gallina files from that build's --output")
    parser.add_argument("--copy-source", help="check copy-service source locations against the supplied .hf file under out/")
    parser.add_argument("--reviewed-revision", help="compare source identities to this full reviewed HoldFast revision")
    args = parser.parse_args(argv)
    comparison = None
    client = None
    if args.operation == "compare":
        if not args.lock or not args.report:
            parser.error("compare requires both --lock and --report")
        comparison = (args.lock, args.report)
        if args.client_bundle is not None and not args.client_build:
            parser.error("--client-bundle requires --client-build")
        if any(value is not None for value in (args.client_lock, args.client_report, args.client_build)):
            if not args.client_lock or not args.client_report:
                parser.error("client comparison requires both --client-lock and --client-report")
            client = (args.client_lock, args.client_report)
    elif any(value is not None for value in (args.lock, args.report, args.client_lock, args.client_report,
                                             args.client_build, args.client_bundle, args.copy_source, args.reviewed_revision)):
        parser.error("only compare accepts locks, reports, a copy source and a reviewed revision")
    try:
        report = holdfast_interfaces.run(corpus.find_root(), args.workspace,
                                         check=args.operation != "export", comparison=comparison, client=client,
                                         copy_source=args.copy_source, client_build=args.client_build,
                                         client_bundle=args.client_bundle, reviewed_revision=args.reviewed_revision)
    except (OSError, ValueError, RecursionError) as error:
        print(f"FAIL holdfast-interfaces: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0
