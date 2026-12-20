# SPDX-License-Identifier: Apache-2.0
"""Export or compare offline HoldFast interface inputs against their local owners."""

import argparse
import json
import sys

from vos import corpus, holdfast_interfaces


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run.py holdfast-interfaces", description=__doc__)
    parser.add_argument("operation", choices=("export", "check"))
    parser.add_argument("workspace", help="checkout-relative out/<workspace> directory, fresh for export")
    args = parser.parse_args(argv)
    try:
        report = holdfast_interfaces.run(corpus.find_root(), args.workspace, check=args.operation == "check")
    except (OSError, ValueError, RecursionError) as error:
        print(f"FAIL holdfast-interfaces: {error}", file=sys.stderr)
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0
