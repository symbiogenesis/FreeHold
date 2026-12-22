# SPDX-License-Identifier: Apache-2.0
"""Check ArenaPlan offline or import its library from an explicitly reviewed Git commit."""

import argparse
import json
import re
import subprocess
from pathlib import Path

from vos import arenaplan_pin as pin
from vos import proofcites, proofheaders
from vos.atomic import atomic_path
from vos.corpus import Corpus, find_root, from_text
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes, file_digests
from vos.register import REGISTER, Register, read_register


def _revision(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError("expected a full lowercase ArenaPlan commit ID")
    return value


def _manifest(revision: str, hashes: dict[str, str]) -> dict[str, object]:
    return {"repository": pin.REPOSITORY, "revision": revision, "sha256": hashes}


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


def check(root: Path, repo: Path | None = None) -> str:
    """Check local content against the pin and optionally against the pinned Git objects."""
    record = json.loads((root / pin.MANIFEST).read_bytes(), object_pairs_hook=unique_object)
    if not isinstance(record, dict):
        raise TypeError("invalid ArenaPlan pin")
    revision = _revision(record.get("revision"))
    files = {path.relative_to(root).as_posix() for path in (root / pin.PACKAGE).rglob("*")
             if path.is_file() and "__pycache__" not in path.parts}
    changed = files.symmetric_difference((*pin.LIBRARY, pin.NOTICE))
    if changed:
        raise ValueError(f"ArenaPlan file set differs: {sorted(changed)}")
    hashes = file_digests(root, (*pin.LIBRARY, pin.NOTICE, "LICENSE.md"))
    reg = _register(root)
    for name in pin.PROOFS:
        hashes[name] = digest_bytes(_proof_source((root / name).read_bytes(), reg))
    if record != _manifest(revision, hashes):
        raise ValueError(f"ArenaPlan sources or notices disagree with {pin.MANIFEST}")
    if repo is not None:
        for name, data in _snapshot(root, repo, revision).items():
            if (root / name).read_bytes() != data:
                raise ValueError(f"{name} differs from ArenaPlan at {revision}")
    return revision


def _snapshot(root: Path, repo: Path, revision: str) -> dict[str, bytes]:
    """Read blobs from Git, never the donor working tree or its executable code."""
    _revision(revision)

    def git(*args: str) -> bytes:
        return subprocess.run(["git", "--no-replace-objects", "-C", str(repo), "cat-file", *args],
                              capture_output=True, check=True, timeout=30).stdout

    if git("-t", revision).strip() != b"commit":
        raise ValueError("ArenaPlan revision must name a commit")
    license_text = git("blob", f"{revision}:LICENSE.md")
    if license_text != (root / "LICENSE.md").read_bytes():
        raise ValueError("ArenaPlan license differs from the shared license. Review before importing.")
    files = {name: git("blob", f"{revision}:{name.removeprefix('tools/')}") for name in pin.LIBRARY}
    for name in pin.PROOFS:
        files[name] = git("blob", f"{revision}:arenaplan/{name}")
    files[pin.NOTICE] = git("blob", f"{revision}:NOTICE")
    hashes = {name: digest_bytes(data) for name, data in files.items()}
    hashes["LICENSE.md"] = digest_bytes(license_text)
    files[pin.MANIFEST] = (json.dumps(_manifest(revision, hashes), indent=2) + "\n").encode()
    reg = _register(root)
    for name in pin.PROOFS:
        data = files[name]
        rendered = proofheaders.render(data.decode("utf-8"), reg).encode("utf-8")
        if _proof_source(rendered, reg) != data:
            raise ValueError(f"{name} cannot round-trip through FreeHold's header generator")
        files[name] = rendered
    return files


def sync(root: Path, repo: Path, revision: str) -> None:
    files = _snapshot(root, repo, revision)
    for name in files:
        target = root / name
        if target.resolve() != target:
            raise ValueError(f"redirected ArenaPlan output: {name}")
    for name, data in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        with atomic_path(root / name) as pending:
            pending.write_bytes(data)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    verify = actions.add_parser("check", help="compare local bytes with the pin offline")
    verify.add_argument("--repo", type=Path, help="also compare with the ArenaPlan Git objects")
    update = actions.add_parser("sync", help="replace the reviewed subset and regenerate its pin")
    update.add_argument("--repo", type=Path, required=True, help="local ArenaPlan Git repository")
    update.add_argument("--revision", required=True, help="reviewed full commit ID")
    args = parser.parse_args(argv)
    root = find_root()
    try:
        if args.action == "sync":
            sync(root, args.repo, args.revision)
        revision = check(root, args.repo if args.action == "check" else None)
    except (OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        print(f"FAIL arenaplan-pin: {error}")
        return 1
    print(f"ok arenaplan-pin: {revision}")
    return 0
