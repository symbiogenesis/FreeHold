# SPDX-License-Identifier: Apache-2.0
"""Compare the supervisor reference and exercise its contained target transport.

    python tools/run.py supervisor check

Generated C answers are compiled as exact equalities against SupervisionTree.v.
Consumer and generated effect controls are reported separately. The target command
is a distinct bounded privilege/transport experiment, not full roster acceptance.
"""

import argparse
from pathlib import Path

from vos import authenticated_kernel_boot, cli, env, lifecycle_target, supervisor
from vos.corpus import find_root


def cmd_check(args: argparse.Namespace) -> int:
    generated = args.generated_manifest
    work = env.load().lane_root / ("supervisor-manifest-check" if generated else "supervisor")
    with env.hold_lock(work, "a supervisor reference comparison"):
        code, output = supervisor.check(find_root(), work, generated_manifest=generated)
    print("\n".join(output))
    return code


def cmd_target(args: argparse.Namespace) -> int:
    generated = args.generated_manifest
    work_name = "supervisor-manifest-target" if generated else "supervisor-target"
    work = env.load().lane_root / ("supervisor-image-manifest" if args.image_manifest else work_name)
    with env.hold_lock(work, "a contained supervisor lifecycle target experiment"):
        report = lifecycle_target.run(find_root(), args.ccomp, args.compiler_config,
                                      args.simulator, args.build_receipt, work, args.timeout,
                                      generated_manifest=generated, image_manifest=args.image_manifest)
    print(f"report: {work / 'report.json'}")
    print("Bounded target transport; full roster acceptance remains open.")
    return 0 if report["ok"] else 1


def cmd_boot_probe(args: argparse.Namespace) -> int:
    name = "signed-scalar-target" if args.target_signature else "signed-scalar-probe"
    work = env.load().lane_root / name
    with env.hold_lock(work, "the signed scalar entry controls"):
        report = authenticated_kernel_boot.run_campaign(
            find_root(), work, args.simulator, args.build_receipt, args.build_source,
            openssl_root=args.openssl_root, target_signature=args.target_signature)
    print(f"Development boot probe report: {work / 'report.json'}")
    return 0 if report["ok"] else 1


def flags(name: str, parser: argparse.ArgumentParser) -> None:
    if name == "boot-probe":
        parser.add_argument("--simulator", type=Path, required=True)
        parser.add_argument("--build-receipt", type=Path, required=True)
        parser.add_argument("--build-source", type=Path, help="live checkout for a shared focused simulator")
        parser.add_argument("--openssl-root", type=Path, help="qualified OpenSSL installation")
        parser.add_argument("--target-signature", action="store_true",
                            help="exercise ML-DSA-87 on the target without commit tracing")
    if name == "check":
        parser.add_argument("--generated-manifest", action="store_true",
                            help="compare the linked generated policy with the Gallina reference")
    if name == "target":
        parser.add_argument("--ccomp", metavar="PATH", type=Path, required=True,
                            help="contained compiler executable")
        parser.add_argument("--compiler-config", metavar="FILE", type=Path, required=True,
                            help="compiler configuration file")
        parser.add_argument("--simulator", metavar="PATH", type=Path, required=True,
                            help="golden emulator executable")
        parser.add_argument("--build-receipt", metavar="FILE", type=Path, required=True,
                            help="matching emulator build receipt")
        parser.add_argument("--timeout", metavar="SECONDS", type=int, default=180,
                            help="time limit per target run (default %(default)s)")
        manifest = parser.add_mutually_exclusive_group()
        manifest.add_argument("--generated-manifest", action="store_true",
                              help="consume the checked production manifest in the bounded target component")
        manifest.add_argument("--image-manifest", action="store_true",
                              help="load the checked manifest in a read-only ELF segment for both consumers")


COMMANDS: cli.Table = {
    "boot-probe": (cmd_boot_probe, "check signed scalar handoff and malformed loads on focused Sail"),
    "check": (cmd_check, "host C against the locked Gallina definitions"),
    "target": (cmd_target, "contained supervisor publication and trusted timer consumption"),
}


def main(argv: list[str] | None = None) -> int:
    return cli.dispatch(__doc__, COMMANDS, argv, flags, prog="run.py supervisor")
