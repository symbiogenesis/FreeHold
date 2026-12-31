# SPDX-License-Identifier: Apache-2.0
"""Check ArenaPlan offline or import its library from an explicitly reviewed Git commit."""

import argparse
import json
import subprocess
from pathlib import Path

from vos import arenaplan_pin as pin
from vos import proofcites, proofheaders
from vos.atomic import atomic_path
from vos.corpus import Corpus, find_root, from_text
from vos.receipts import digest_bytes
from vos.register import REGISTER, Register, read_register


def _register(root: Path) -> Register:
    document = from_text((root / REGISTER).read_text(encoding="utf-8"), REGISTER)
    return read_register(Corpus(root, [document], {}, [REGISTER]))


def _proof_source(data: bytes, reg: Register) -> bytes:
    """Reverse only the canonical FreeHold header insertion, preserving every donor byte."""
    text = data.decode("utf-8")
    before, begin, rest = text.partition("   " + proofcites.DERIVED_BEGIN)
    _, end, after = rest.partition(proofcites.DERIVED_END + "\n")
    source = before + after
    if (not begin or not end or proofcites.derived(source).spans
            or proofheaders.render(source, reg) != text):
        raise ValueError("expected exactly the generated FreeHold requirement manifest")
    return source.encode("utf-8")


def _check_proofs(root: Path, record: pin.Pin, repo: Path | None) -> None:
    reg = _register(root)
    donor = pin.snapshot(repo, record.proof_revision, proofs=True) if repo is not None else None
    for name in pin.PROOFS:
        original = _proof_source((root / name).read_bytes(), reg)
        if (digest_bytes(original) != record.proof_hashes[name]
                or (donor is not None and donor.get(f"arenaplan/{name}") != original)):
            raise ValueError(f"{name} differs from ArenaPlan at {record.proof_revision}")


def check(root: Path, repo: Path | None = None) -> str:
    """Check the local import offline, optionally comparing with committed Git objects."""
    record = pin.read(root)
    pin.verify(root, record)
    if repo is not None:
        files = pin.snapshot(repo, record.revision)
        if {name: digest_bytes(data) for name, data in files.items()} != record.hashes:
            raise ValueError("ArenaPlan pin differs from the selected Git objects")
    directory = root / record.directory
    for name, source in ((pin.NOTICE, "NOTICE"), ("LICENSE.md", "LICENSE.md")):
        if (root / name).read_bytes() != (directory / source).read_bytes():
            raise ValueError(f"{name} differs from ArenaPlan at {record.revision}")
    _check_proofs(root, record, repo)
    return record.revision


def sync(root: Path, repo: Path, revision: str) -> None:
    """Refresh the package receipt and preserve the separately reviewed Rocq donor."""
    upstream = pin.snapshot(repo, revision)
    if upstream["LICENSE.md"] != (root / "LICENSE.md").read_bytes():
        raise ValueError("ArenaPlan license differs from the shared license. Review before importing.")
    hashes = {name: digest_bytes(data) for name, data in upstream.items()}
    if hashes.keys() != pin.INPUTS:
        raise ValueError("missing or unexpected ArenaPlan build or model input")
    prior = pin.read(root)
    _check_proofs(root, prior, repo)
    record = {"repository": pin.REPOSITORY, "revision": revision, "sha256": hashes,
              "rocq": {"revision": prior.proof_revision, "sha256": prior.proof_hashes}}
    files = {pin.NOTICE: upstream["NOTICE"]}
    files[pin.MANIFEST] = (json.dumps(record, indent=2) + "\n").encode()
    for name in files:
        target = root / name
        if target.resolve() != target:
            raise ValueError(f"redirected ArenaPlan output: {name}")
    for name, data in files.items():
        with atomic_path(root / name) as pending:
            pending.write_bytes(data)
    pin.prepare(root, repo)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="run.py arenaplan-pin", description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    prepare = actions.add_parser("prepare", help="obtain the exact pinned package and verify all files")
    prepare.add_argument("--repo", type=Path, help="use a local Git clone instead of fetching")
    verify = actions.add_parser("check", help="compare local bytes with the pin offline")
    verify.add_argument("--repo", type=Path, help="also compare with the ArenaPlan Git objects")
    update = actions.add_parser("sync", help="refresh the reviewed pin, notice and proof inputs")
    update.add_argument("--repo", type=Path, required=True, help="local ArenaPlan Git repository")
    update.add_argument("--revision", required=True, help="reviewed full commit ID")
    args = parser.parse_args(argv)
    root = find_root()
    try:
        if args.action == "sync":
            sync(root, args.repo, args.revision)
        elif args.action == "prepare":
            pin.prepare(root, args.repo)
        revision = check(root, args.repo if args.action == "check" else None)
    except (KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"FAIL arenaplan-pin: {error}")
        return 1
    print(f"ok arenaplan-pin: {revision}")
    return 0
