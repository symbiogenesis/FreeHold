# SPDX-License-Identifier: Apache-2.0
"""Exercise the generated staging and header functions on the host or on scalar Sail."""

import argparse
import json
import subprocess
from pathlib import Path

from vos import boot, corpus, descriptor_trial, dialect, ring


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, prog="run.py descriptor-trial")
    parser.add_argument("--descriptor", type=Path, required=True, help="generated descriptor_check.c")
    parser.add_argument("--stage", type=Path, required=True, help="StageInto lowering")
    parser.add_argument("--receipt", type=Path, required=True, help="StageInto lower-sync stdout")
    parser.add_argument("--target", type=Path, nargs=3, metavar=("CCOMP", "SIMULATOR", "BUILD_RECEIPT"),
                        help="run the purecap comparison on a focused simulator")
    parser.add_argument("--build-source", type=Path, help="source checkout of a shared simulator")
    args = parser.parse_args(argv)
    if args.build_source and not args.target:
        parser.error("--build-source requires --target")
    root = corpus.find_root()
    try:
        inputs = args.descriptor.read_bytes(), args.stage.read_bytes(), args.receipt.read_bytes()
        if args.target:
            from vos import descriptor_target

            report = descriptor_target.run(root, *inputs, *args.target, build_source=args.build_source)
        else:
            report = descriptor_trial.run(root, *inputs)
    except (OSError, TypeError, ValueError, ring.RingError, dialect.AsmError, boot.RefusalError,
            subprocess.SubprocessError) as exc:
        print(f"FAIL: {exc}")
        return 1
    print(json.dumps(report, sort_keys=True, indent=2))
    return 0
