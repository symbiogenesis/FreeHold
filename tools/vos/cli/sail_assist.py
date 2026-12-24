# SPDX-License-Identifier: Apache-2.0
"""Record bounded Sail repair sessions and preserve actual compiler diagnostics."""

import argparse
import json
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

from vos import env, sailassist


def _check_checkout(environment: env.Environment) -> None:
    checkout = Path(__file__).resolve().parents[3]
    if environment.root.resolve() != checkout or environment.model.resolve() != checkout / "model":
        raise ValueError("sail-assist requires this checkout's root and model; VOS_ROOT/VOS_MODEL overrides are unsupported")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py sail-assist", description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    for action in ("init", "status", "typecheck", "pause", "resume", "replan", "finish", "recover"):
        command = subs.add_parser(action, suggest_on_error=True)
        command.add_argument("session", help="name of the repair session in this lane")
        command.add_argument("--json", action="store_true")
        if action == "init":
            command.add_argument("--plan", metavar="FILE", type=Path, required=True,
                                 help="repair plan JSON")
            command.add_argument("--attempt-limit", metavar="N", type=int, default=12,
                                 help="maximum number of typecheck attempts (default %(default)s)")
            command.add_argument("--active-seconds", metavar="N", type=int, default=1800,
                                 help="active session time budget in seconds (default %(default)s)")
        elif action == "typecheck":
            command.add_argument("--change", metavar="TEXT", required=True,
                                 help="describe the candidate change being checked")
            command.add_argument("--timeout", metavar="SECONDS", type=float, default=600,
                                 help="compiler time limit (default %(default)s)")
        elif action != "status":
            command.add_argument("--note", metavar="TEXT", required=True,
                                 help="record the reason for this session transition")
    args = parser.parse_args(argv)
    try:
        with redirect_stdout(sys.stderr):
            environment = env.load(toolchain=args.action == "typecheck")
        _check_checkout(environment)
        directory = sailassist.session_dir(environment.lane_root, args.session)
        code = 0
        with env.hold_lock(directory, "a Sail assistance session"):
            if args.action == "init":
                result = sailassist.status(sailassist.initialize(
                    environment.root, directory, sailassist.read_json(args.plan), args.attempt_limit, args.active_seconds))
            elif args.action == "typecheck":
                log_directory = environment.log_root / f"sail-assist-{environment.lane or 'main'}"
                result, code = sailassist.typecheck(environment.root, directory, log_directory,
                                                   args.change, args.timeout)
            elif args.action == "status":
                result = sailassist.status(sailassist.load(directory))
            else:
                result = sailassist.status(sailassist.transition(environment.root, directory, args.action, args.note))
    except (OSError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(f"sail-assist: {exc}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(result, ensure_ascii=True, indent=2, allow_nan=False))
    else:
        print(f"{args.session}: {result['checkpoint']['state']}; "
              f"{len(result['checkpoint']['attempts'])} attempt(s); "
              f"{result['remaining_seconds']:.1f}s remaining")
        print(result["reason"] or result["checkpoint"]["next_action"])
        print("Advisory handoff journal; acceptance requires the artifact's existing gates.")
    return code
