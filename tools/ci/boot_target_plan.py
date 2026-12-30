#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Normalize the decimal timeout before the requested checkout verifies staging."""

import argparse
import re
import sys
from pathlib import Path

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))


def case_timeout(value: str, maximum: int) -> int:
    """Normalize decimal seconds within the campaign's fixed execution budget."""
    if (len(value) > len(str(maximum)) or re.fullmatch(r"[0-9]+", value) is None
            or not 1 <= int(value) <= maximum):
        raise ValueError(f"case_timeout must be a whole number of seconds from 1 to {maximum}")
    return int(value)


def maximum_timeout(name: str) -> int:
    if name == "boot-chain":
        from vos import boot_chain_target

        return boot_chain_target.TIMEOUTS["boot"]
    # Two phases of at most one case timeout each fit the 320-minute step.
    return 9600


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, description=__doc__)
    parser.add_argument("campaign", choices=("boot-chain", "boot-crypto"))
    parser.add_argument("--timeout", required=True)
    parser.add_argument("--github-output", type=Path,
                        help="append the validated decimal timeout for dependent jobs")
    args = parser.parse_args(argv)
    try:
        seconds = case_timeout(args.timeout, maximum_timeout(args.campaign))
        if args.github_output is not None:
            with args.github_output.open("a", encoding="utf-8", newline="\n") as output:
                output.write(f"case_timeout={seconds}\n")
    except (OSError, ValueError, TypeError, KeyError, ImportError, RuntimeError) as error:
        print(f"FAIL {args.campaign} plan: {error}")
        return 1
    print(f"ok {args.campaign} timeout {seconds} seconds")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
