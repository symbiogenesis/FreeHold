#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage and verify the Q45 trial in a disposable Guest CI checkout."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from vos.atomic import atomic_path  # noqa: E402
from vos.jsonutil import unique_object  # noqa: E402
from vos.pyversion import require_supported  # noqa: E402

CANDIDATES = Path("docs/implementation/evidence/opam-20261224")
PIN = Path("tools/vos/proofenv.py")
LOCKS = {"rocq": "proof-gate.lock", "sail": "sail.lock"}
VERSION = "9.3.1"


def stage(root: Path) -> None:
    """Change only the two snapshots and the expected prover in the runner copy."""
    source = (root / PIN).read_bytes()
    old = b'\nROCQ_VERSION = "9.3.0"\n'
    if source.count(old) != 1:
        raise ValueError("the production Rocq pin has moved, review the trial")
    replacements = {root / PIN: source.replace(old, f'\nROCQ_VERSION = "{VERSION}"\n'.encode())}
    for name in LOCKS.values():
        destination = root / "tools/opam" / name
        candidate = (root / CANDIDATES / name).read_bytes()
        if not candidate or candidate == destination.read_bytes():
            raise ValueError(f"{name} needs a distinct candidate export")
        replacements[destination] = candidate
    for path, data in replacements.items():
        with atomic_path(path) as pending:
            pending.write_bytes(data)


def verify(root: Path, guest: Path, selected: list[str]) -> None:
    """Require the bootstrap and a fresh export to agree with each requested snapshot."""
    from ci.bootstrap_guest import OPAM_ROOTS
    from vos import env, receipts

    logs = guest / "logs"
    record = json.loads((logs / "bootstrap.json").read_bytes(), object_pairs_hook=unique_object)
    if (record["rocq"] != VERSION
            or record["exit_code"] != 0 or record["toolchains"] != selected
            or record["source_revision"] != os.environ["GUEST_REVISION"]):
        raise ValueError("candidate bootstrap differs from the requested prover, tools or revision")
    snapshots = {}
    for name, switch in (("rocq", env.ROCQ_SWITCH), ("sail", env.SAIL_SWITCH)):
        if name not in selected:
            continue
        filename = LOCKS[name]
        expected = (root / CANDIDATES / filename).read_bytes()
        output = logs / filename
        # Import into an empty switch leaves its compiler invariant empty. Restore
        # that metadata without allowing a second solver run to change any package.
        switch_args = [f"--root={guest / OPAM_ROOTS[name]}", f"--switch={switch}"]
        subprocess.run([guest / "bin/opam", "switch", "set-invariant", *switch_args,
                        "--no-action", f"ocaml-base-compiler.{env.OCAML_VERSION}", "-y"],
                       check=True, timeout=120, stdin=subprocess.DEVNULL)
        exported = subprocess.check_output(
            [guest / "bin/opam", "switch", "export", *switch_args, "-"],
            timeout=120, stdin=subprocess.DEVNULL)
        with atomic_path(output) as pending:
            pending.write_bytes(exported)
        if exported != expected or (root / "tools/opam" / filename).read_bytes() != expected:
            raise ValueError(f"imported {switch} differs from {filename}")
        snapshots[name] = receipts.digest(output)
    if not snapshots or snapshots != record["snapshots"]:
        raise ValueError("bootstrap did not consume the candidate exports")
    diff = subprocess.check_output(["git", "diff", "HEAD", "--", PIN, "tools/opam"], cwd=root)
    with atomic_path(logs / "opam-candidate.patch") as pending:
        pending.write_bytes(diff)


def main() -> None:
    require_supported(ROOT)
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("GUEST_COLD") != "true"
            or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
            or os.environ.get("GITHUB_REF") != "refs/heads/main"
            or os.environ.get("GUEST_OPAM_CANDIDATE") != "true"
            or Path(os.environ["GITHUB_WORKSPACE"]).resolve() != ROOT):
        raise SystemExit("the opam trial requires a cold manual Guest CI checkout on main")
    match sys.argv[1:]:
        case ["stage"]:
            subprocess.run(["git", "diff", "--exit-code", "HEAD", "--", PIN, "tools/opam", CANDIDATES],
                           cwd=ROOT, check=True)
            stage(ROOT)
        case ["verify", *options]:
            from ci.bootstrap_guest import TOOLCHAINS, selection

            parser = argparse.ArgumentParser(suggest_on_error=True)
            parser.add_argument("--toolchain", action="append", required=True, choices=TOOLCHAINS)
            verify(ROOT, Path.home() / "freehold-guest", list(selection(parser.parse_args(options).toolchain)))
        case _:
            raise SystemExit("expected stage or verify")


if __name__ == "__main__":
    main()
