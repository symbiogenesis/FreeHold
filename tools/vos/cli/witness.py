# SPDX-License-Identifier: Apache-2.0
"""Check quorum intersection for flat witness policies under ideal trust assumptions."""

import argparse
import hashlib
import json
from dataclasses import asdict
from pathlib import Path

from vos import witness


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, description=__doc__, prog="run.py witness")
    parser.add_argument("command", choices=("qualify",))
    parser.add_argument("--witness-limit", "--max-n", type=int, default=6, choices=range(1, 7),
                        help="enumerate configurations from one witness up to this count (default %(default)s)")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    result = witness.quorum_sweep(args.witness_limit)
    source = "tools/vos/witness.py"
    digest = hashlib.sha256(Path(witness.__file__).read_bytes()).hexdigest()
    if args.json:
        print(json.dumps({**asdict(result), "source": source, "source_sha256": digest,
                          "scope": "bounded enumeration with ideal authentication and storage; "
                          "production validator remains open; reference-model theorem: proofs/WitnessContinuity.v"}, sort_keys=True))
    else:
        verdict = "FAIL" if result.disagreements else "ok"
        print(f"{verdict} flat-policy honest intersection: N=1..{result.max_n}, "
              f"{result.policies} policies, {result.assignments} quorum/fault assignments")
        for disagreement in result.disagreements:
            print(f"FAIL {disagreement}")
        print(f"model: {source} sha256 {digest}")
        print("scope: bounded enumeration; authentication and durable continuity are "
              "ideal assumptions; production validator remains open; reference-model theorem: proofs/WitnessContinuity.v")
        print("state/transition qualification: run.py test --only witness")
    return 1 if result.disagreements else 0
