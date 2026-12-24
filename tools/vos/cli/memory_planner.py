# SPDX-License-Identifier: Apache-2.0
"""Check and improve portable fixed-instance memory plans with separate evidence."""

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

from arenaplan import adapters
from arenaplan import cli as portable

from vos import arenaplan_pin, env
from vos.corpus import find_root


def parser() -> argparse.ArgumentParser:
    # Native executables and waiving the per-pool bound are outside this interface.
    result = argparse.ArgumentParser(suggest_on_error=True, prog="run.py memory-planner", description=__doc__,
                                     argument_default=argparse.SUPPRESS, allow_abbrev=False)
    result.add_argument("action", choices=("plan", "check", "solve", "verify", "demo", "contracts",
                                          "resources", "resource-proof", "demo-tflm", "structure-corpus"))
    result.add_argument("--instance", metavar="FILE", type=Path, help="portable instance JSON")
    result.add_argument("--baseline", metavar="FILE", type=Path, help="standing placement JSON, checked first")
    result.add_argument("--candidate", metavar="FILE", type=Path, action="append",
                        help="candidate placement JSON; repeat for a portfolio")
    result.add_argument("--contract", metavar="FILE", type=Path, help="bounded component contract JSON")
    result.add_argument("--resource-budget", metavar="FILE", type=Path,
                        help="resource contract JSON including placement, budgets and event costs")
    result.add_argument("--evidence", metavar="FILE", type=Path,
                        help="complete result JSON for independent replay")
    result.add_argument("--work-budget", metavar="N", type=int,
                        help="deterministic optional search budget; zero retains supplied candidates")
    result.add_argument("--certify", action="store_true", help="request independent finite optimality replay")
    result.add_argument("--replay-budget", metavar="N", type=int,
                        help="independent replay limit (default: 100000)")
    result.add_argument("--two-stack", action="store_true",
                        help="try the recognized bipartite-crossing candidate; requires an explicit object limit")
    result.add_argument("--two-stack-max-objects", metavar="N", type=int,
                        help="declared object-count limit for --two-stack or structure-corpus")
    result.add_argument("--json", action="store_true", default=False, help="emit the full result and evidence")
    return result


def run(args: argparse.Namespace, inputs: dict[str, str]) -> dict[str, Any]:
    if args.action == "demo-tflm":
        for name in vars(args):
            if name not in {"action", "json"}:
                raise ValueError(f"--{name.replace('_', '-')} is unsupported by demo-tflm")
        root = find_root()
        output = (env.lane_root(env.lane_of(root)) / "memory-planner-tflm").resolve()
        if output.is_relative_to(root.resolve()) or not output.is_relative_to(env.BUILD_ROOT):
            raise ValueError("TFLM guest outputs must stay below /root/build and outside the checkout")
        return {**adapters.tflm_demo(output=output), "output_directory": str(output)}

    # Take the upstream defaults for options outside the FreeHold parser.
    # Search remains opt-in for solve, even when there is no standing plan.
    options = portable.parser().parse_args([args.action])
    if args.action == "solve":
        options.work_budget = 0
    vars(options).update(vars(args))
    report = portable.run(options, inputs)
    if args.action == "structure-corpus":
        if report.get("schema") != "arenaplan-two-stack-corpus-v1":
            raise ValueError("unsupported ArenaPlan two-stack corpus schema")
        return {**report, "schema": "vos-two-stack-corpus-v1"}
    if args.action == "verify":
        return {"evidence": report["evidence"]}
    return report


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    inputs: dict[str, str] = {}
    result: dict[str, Any]
    try:
        result = run(args, inputs)
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as err:
        result = {"evidence": {"status": "unknown/unsupported", "findings": [str(err)]}}
        code = 2
    else:
        evidence = result.get("evidence", {})
        if args.action in {"plan", "check", "demo", "solve"}:
            code = 0 if result.get("placement") is not None else 1
        elif args.action == "verify":
            code = 0 if evidence.get("status") in {"checked feasible", "checked optimal", "checked infeasible"} else 1
        else:
            code = 1 if result.get("errors") or evidence.get("findings") else 0
    result["input_sha256"] = inputs
    result["sources_sha256"] = arenaplan_pin.source_identity(find_root(), "tools/vos/cli/memory_planner.py")
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        evidence = result.get("evidence", {})
        print(evidence.get("status", result.get("status", "contract extracted")))
        for finding in evidence.get("findings", []):
            print(f"  {finding}")
        print("Use --json for placements, input identities, assumptions and evidence.")
    return code
