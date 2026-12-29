# SPDX-License-Identifier: Apache-2.0
"""Check the copy service's bounded C against the shipped ring reference.

    python tools/run.py copy-service check
"""

import argparse
import json
import subprocess
from pathlib import Path

from vos import (
    asm,
    cli,
    copy_notification,
    copy_package,
    copy_partition,
    copy_service,
    copy_target,
    elastic_pool_target,
    env,
    scalar_join,
)
from vos.corpus import find_root


def cmd_check(_args: argparse.Namespace) -> int:
    work = env.load().lane_root / "copy-service"
    with env.hold_lock(work, "a copy service reference comparison"):
        code, output = copy_service.check(find_root(), work)
    print("\n".join(output))
    return code


def cmd_target(args: argparse.Namespace) -> int:
    work = env.load().lane_root / "copy-target"
    reference = args.reference or env.load().lane_root / "copy-service"
    with env.hold_lock(work, "a scalar copy service target comparison"):
        report = copy_target.run(find_root(), work, reference, args.ccomp,
                                 args.ccomp_arg, args.simulator, args.build_receipt)
    print(f"ok copy target: {report['rows']} reference rows and actual atomic payload controls")
    print(f"report: {work / 'report.json'}")
    print(report["limits"])
    return 0


def cmd_notification(args: argparse.Namespace) -> int:
    work = env.load().lane_root / "copy-notification"
    with env.hold_lock(work, "an actual copy notification experiment"):
        report = copy_notification.run(find_root(), work, args.ccomp, args.ccomp_arg,
                                       args.simulator, args.build_receipt)
    print(f"ok actual copy notification, ordinary poll and two executed controls: {work / 'report.json'}")
    print(report["limits"])
    return 0


def target_parser(name: str, parser: argparse.ArgumentParser) -> None:
    if name == "probe-pool":
        parser.add_argument("--ccomp", type=Path, required=True, help="qualified Q39 compiler")
        parser.add_argument("--build", type=Path, required=True, help="Sail build directory")
        parser.add_argument("--build-source", type=Path, help="checkout that produced a shared simulator")
        parser.add_argument("--out", required=True, help="fresh report directory under out/")
        return
    if name == "prepare-package":
        parser.add_argument("--output", metavar="DIR", type=Path, required=True,
                            help="directory for the prepared package and source record")
        parser.add_argument("--check", action="store_true", help="replay the prepared source record without publishing")
        return
    if name in {"check-package-syntax", "lower-package"}:
        parser.add_argument("--prepared", metavar="DIR", type=Path, required=True,
                            help="prepared package directory")
        if name == "lower-package":
            parser.add_argument("--ccomp", metavar="PATH", type=Path, required=True,
                                help="contained compiler executable")
        return
    if name not in {"target", "notification", "partition", "join", "probe-recovery"}:
        return
    parser.add_argument("--ccomp", metavar="PATH", type=Path, required=True,
                        help="contained compiler executable")
    parser.add_argument("--ccomp-arg", metavar="ARG", action="append", default=[],
                        help="compiler argument (repeatable)")
    parser.add_argument("--simulator", metavar="PATH", type=Path, required=True,
                        help="golden emulator executable")
    parser.add_argument("--build-receipt", metavar="FILE", type=Path, required=True,
                        help="matching emulator build receipt")
    parser.add_argument("--reference", metavar="DIR", type=Path,
                        help="reference comparison directory (used by target only)")
    if name in {"join", "probe-recovery"}:
        parser.add_argument("--timeout", metavar="SECONDS", type=int, default=1800,
                            help="time limit per compilation or target run (default %(default)s)")
    if name == "join":
        parser.add_argument("--generated-manifest", action="store_true",
                            help="consume the checked production supervisor manifest in the scalar join")
        parser.add_argument("--image-manifest", action="store_true",
                            help="bind kernel and supervisor to one checked read-only manifest load")
    if name == "probe-recovery":
        parser.add_argument("--focused-simulator-root", metavar="CHECKOUT", type=Path, required=True,
                            help="validate a focused simulator against its live producer checkout and this model")


def cmd_partition(args: argparse.Namespace) -> int:
    work = env.load().lane_root / "copy-partition"
    with env.hold_lock(work, "a confined copy activation target experiment"):
        report = copy_partition.run(find_root(), work, args.ccomp, args.ccomp_arg,
                                    args.simulator, args.build_receipt)
    print(f"report: {work / 'report.json'}")
    print(report["limits"])
    return 0 if report["ok"] else 1


def cmd_join(args: argparse.Namespace) -> int:
    directory = "scalar-manifest-join" if args.generated_manifest else "scalar-join"
    if args.image_manifest:
        directory = "scalar-image-join"
    work = env.load().lane_root / directory
    with env.hold_lock(work, "the scalar supervisor and copy integration checkpoint"):
        report = scalar_join.run(find_root(), work, args.ccomp, args.ccomp_arg,
                                 args.simulator, args.build_receipt, args.timeout,
                                 generated_manifest=args.generated_manifest, image_manifest=args.image_manifest)
    print(f"report: {work / 'report.json'}")
    print(report["limits"])
    return 0 if report["ok"] else 1


def cmd_probe_recovery(args: argparse.Namespace) -> int:
    work = env.load().lane_root / "scalar-recovery-probe"
    with env.hold_lock(work, "a focused supervisor and copy recovery probe"):
        report = scalar_join.run(find_root(), work, args.ccomp, args.ccomp_arg,
                                 args.simulator, args.build_receipt, args.timeout,
                                 image_manifest=True, focused_simulator_root=args.focused_simulator_root)
    print(f"focused recovery probe: {work / 'report.json'}")
    print("Full model acceptance pending.", report["limits"])
    return 0 if report["ok"] else 1


def cmd_prepare_package(args: argparse.Namespace) -> int:
    try:
        operation = copy_package.check if args.check else copy_package.prepare
        operation(find_root(), args.output)
    except (OSError, ValueError) as error:
        print(f"FAIL copy package sources: {error}")
        return 1
    print(f"ok copy package sources: {args.output / copy_package.RECORD}")
    print(copy_package.LIMITS)
    return 0


def cmd_check_package_syntax(args: argparse.Namespace) -> int:
    try:
        report = copy_package.check_syntax(find_root(), args.prepared, env.load(toolchain=False).lane_root)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"FAIL copy package native syntax: {error}")
        return 1
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["returncode"] == 0 else 1


def cmd_lower_package(args: argparse.Namespace) -> int:
    work = env.load(toolchain=False).lane_root / "copy-package-target"
    try:
        with env.hold_lock(work, "standalone copy package lowering"):
            copy_package.lower(find_root(), args.prepared, work, args.ccomp)
    except (OSError, ValueError, asm.AsmError) as error:
        print(f"FAIL copy package target emission: {error}")
        return 1
    print(f"ok copy package target emission: {work / copy_package.TARGET_RECORD}")
    return 0


def cmd_probe_pool(args: argparse.Namespace) -> int:
    lane = env.load().lane_root / "elastic-pool"
    try:
        with env.hold_lock(lane, "a focused pool service replay"):
            result = elastic_pool_target.run(find_root(), lane, args.ccomp, args.build, args.build_source, args.out)
    except (asm.AsmError, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL pool probe: {error}")
        return 1
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


COMMANDS: cli.Table = {
    "probe-pool": (cmd_probe_pool, "qualified purecap pool history on a focused simulator"),
    "check": (cmd_check, "bounded C and atomic payload controls against the ring reference"),
    "target": (cmd_target, "accepted scalar stages and actual fenced ring adapter"),
    "notification": (cmd_notification, "actual interrupt-file store and ordinary pending load"),
    "partition": (cmd_partition, "confined copy payload, fault and private activation reset"),
    "join": (cmd_join, "scalar supervisor and copy payload/fault/restart checkpoint"),
    "probe-recovery": (cmd_probe_recovery, "development probe of interrupted copy on a focused simulator"),
    "prepare-package": (cmd_prepare_package, "prepare or replay standalone copy-service sources and adapters"),
    "check-package-syntax": (cmd_check_package_syntax, "check and report strict native syntax of a prepared copy service"),
    "lower-package": (cmd_lower_package, "emit and assemble the complete standalone copy-service stream"),
}


def main(argv: list[str] | None = None) -> int:
    return cli.dispatch(__doc__, COMMANDS, argv, target_parser, prog="run.py copy-service")
