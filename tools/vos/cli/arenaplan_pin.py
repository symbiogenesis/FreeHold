# SPDX-License-Identifier: Apache-2.0
"""Check ArenaPlan offline or import its library from an explicitly reviewed Git commit."""

import argparse
import json
import re
import subprocess
from pathlib import Path

from vos import arenaplan_pin as pin
from vos.atomic import atomic_path
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes, file_digests


def _revision(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError("expected a full lowercase ArenaPlan commit ID")
    return value


def _manifest(revision: str, hashes: dict[str, str]) -> dict[str, object]:
    return {"repository": pin.REPOSITORY, "revision": revision, "sha256": hashes}


def check(root: Path, repo: Path | None = None) -> str:
    """Check local content against the pin and optionally against the pinned Git objects."""
    record = json.loads((root / pin.MANIFEST).read_bytes(), object_pairs_hook=unique_object)
    if not isinstance(record, dict):
        raise TypeError("invalid ArenaPlan pin")
    revision = _revision(record.get("revision"))
    modules = {path.relative_to(root).as_posix() for path in (root / pin.PACKAGE).rglob("*.py")}
    if modules != set(pin.SOURCES):
        raise ValueError(f"ArenaPlan module set differs: {sorted(modules.symmetric_difference(pin.SOURCES))}")
    hashes = file_digests(root, (*pin.SOURCES, pin.NOTICE, "LICENSE.md"))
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
    files = {name: git("blob", f"{revision}:{name.removeprefix('tools/')}") for name in pin.SOURCES}
    files[pin.NOTICE] = git("blob", f"{revision}:NOTICE")
    hashes = {name: digest_bytes(data) for name, data in files.items()}
    hashes["LICENSE.md"] = digest_bytes(license_text)
    files[pin.MANIFEST] = (json.dumps(_manifest(revision, hashes), indent=2) + "\n").encode()
    return files


def sync(root: Path, repo: Path, revision: str) -> None:
    files = _snapshot(root, repo, revision)
    for name in files:
        target = root / name
        if target.resolve() != target:
            raise ValueError(f"redirected ArenaPlan output: {name}")
    (root / pin.PACKAGE).mkdir(exist_ok=True)
    for name, data in files.items():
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
