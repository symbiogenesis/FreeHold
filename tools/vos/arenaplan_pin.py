# SPDX-License-Identifier: Apache-2.0
"""Prepare and authenticate the external ArenaPlan package before importing it."""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import NamedTuple

from vos.jsonutil import unique_object
from vos.receipts import digest_bytes, file_digests

REPOSITORY = "https://github.com/symbiogenesis/ArenaPlan"
MANIFEST = "tools/memory-planner/arenaplan.json"
NOTICE = "tools/memory-planner/NOTICE.md"
PROOFS = tuple(f"proofs/MemoryPlanner{name}.v" for name in ("Contracts", "Resources", "Certificates"))
MODELS = tuple(f"arenaplan/proofs/MemoryPlanner{name}.hf"
               for name in ("Contracts", "Resources", "Certificates", "Placement", "Query"))


class Pin(NamedTuple):
    revision: str
    hashes: dict[str, str]
    proof_revision: str
    proof_hashes: dict[str, str]

    @property
    def directory(self) -> str:
        return f"out/arenaplan/{self.revision}"


def revision_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{40}", value):
        raise ValueError("expected a full lowercase ArenaPlan commit ID")
    return value


def _package_path(name: str) -> bool:
    return bool(re.fullmatch(r"arenaplan/(?:[a-zA-Z0-9_-]+/)*[a-zA-Z0-9_-]+[.][a-zA-Z0-9]+", name))


def read(root: Path) -> Pin:
    record = json.loads((root / MANIFEST).read_bytes(), object_pairs_hook=unique_object)
    if (not isinstance(record, dict) or set(record) != {"repository", "revision", "sha256", "rocq"}
            or record["repository"] != REPOSITORY):
        raise ValueError("invalid ArenaPlan pin")
    hashes = record["sha256"]
    required = {"LICENSE.md", "NOTICE", "arenaplan/__init__.py", "arenaplan/core.py", *MODELS}
    if (not isinstance(hashes, dict) or not required <= hashes.keys()
            or any((name not in {"LICENSE.md", "NOTICE"} and not _package_path(name))
                   or not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value)
                   for name, value in hashes.items())):
        raise ValueError("invalid ArenaPlan source manifest")
    donor = record["rocq"]
    if (not isinstance(donor, dict) or set(donor) != {"revision", "sha256"}
            or not isinstance(donor["sha256"], dict) or set(donor["sha256"]) != set(PROOFS)
            or any(not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value)
                   for value in donor["sha256"].values())):
        raise ValueError("invalid ArenaPlan proof manifest")
    return Pin(revision_id(record["revision"]), hashes, revision_id(donor["revision"]), donor["sha256"])


def package(root: Path) -> str:
    return f"{read(root).directory}/arenaplan"


def sources(root: Path) -> tuple[str, ...]:
    pin = read(root)
    return tuple(f"{pin.directory}/{name}" for name in pin.hashes if name.startswith("arenaplan/")) + PROOFS


def snapshot(repo: Path, revision: str) -> dict[str, bytes]:
    """Read the package from immutable Git objects, independent of checkout and line endings."""
    revision_id(revision)

    def git(*args: str, data: bytes = b"") -> bytes:
        return subprocess.run(["git", "--no-replace-objects", "-C", str(repo), *args],
                              input=data, capture_output=True, check=True, timeout=30).stdout

    if git("cat-file", "-t", revision).strip() != b"commit":
        raise ValueError("ArenaPlan revision must name a commit")
    entries = git("ls-tree", "-rz", revision, "--", "arenaplan", "LICENSE.md", "NOTICE")
    objects: dict[str, str] = {}
    for entry in entries.decode().split("\0"):
        if not entry:
            continue
        meta, name = entry.split("\t", 1)
        mode, kind, oid = meta.split()
        if (mode != "100644" or kind != "blob"
                or (name not in {"LICENSE.md", "NOTICE"} and not _package_path(name))):
            raise ValueError(f"unexpected ArenaPlan input: {entry}")
        objects[name] = oid
    output = git("cat-file", "--batch", data="".join(f"{oid}\n" for oid in objects.values()).encode())
    files: dict[str, bytes] = {}
    for name, oid in objects.items():
        header, _, output = output.partition(b"\n")
        actual, kind, size = header.decode().split()
        length = int(size)
        if actual != oid or kind != "blob" or output[length:length + 1] != b"\n":
            raise ValueError(f"invalid ArenaPlan Git object: {name}")
        files[name], output = output[:length], output[length + 1:]
    return files


def verify(root: Path, pin: Pin) -> None:
    """Reject missing, modified, extra or redirected files in the import directory."""
    directory = root / pin.directory
    if directory.resolve() != directory:
        raise ValueError(f"redirected ArenaPlan cache: {directory}")
    names = []
    for path in directory.rglob("*"):
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"redirected ArenaPlan source: {path}")
        if not path.is_dir() and not (path.parent.name == "__pycache__" and path.suffix == ".pyc"):
            names.append(path.relative_to(directory).as_posix())
    if set(names) != pin.hashes.keys() or file_digests(directory, names) != pin.hashes:
        raise ValueError(f"ArenaPlan cache differs from {MANIFEST}: {directory}")


def prepare(root: Path, repo: Path | None = None) -> Path:
    """Publish only a complete verified revision. Existing caches are checked offline."""
    pin = read(root)
    directory = root / pin.directory
    if directory.resolve() != directory:
        raise ValueError(f"redirected ArenaPlan cache: {directory}")
    if not directory.exists():
        if repo is None and os.environ.get("VOS_ARENAPLAN_OFFLINE") == "1":
            raise ValueError("missing ArenaPlan cache, run arenaplan-pin prepare before offline checks")
        directory.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory.parent) as scratch:
            staging = Path(scratch) / "package"
            if repo is None:
                repo = Path(scratch) / "git"
                subprocess.run(["git", "init", "--quiet", "--bare", str(repo)], check=True, timeout=30)
                subprocess.run(["git", "-C", str(repo), "fetch", "--quiet", "--no-tags", "--depth=1",
                                REPOSITORY, pin.revision], check=True, timeout=120)
            files = snapshot(repo, pin.revision)
            if {name: digest_bytes(data) for name, data in files.items()} != pin.hashes:
                raise ValueError(f"ArenaPlan Git objects differ from {MANIFEST}")
            for name, data in files.items():
                path = staging / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            try:
                staging.rename(directory)
            except OSError:
                # A concurrent command can publish the same revision first.
                if not directory.is_dir():
                    raise
    verify(root, pin)
    return directory


def activate() -> None:
    """Expose only the verified import root to this command and its spawned workers."""
    root = Path(__file__).resolve().parents[2]
    directory = prepare(root)
    sys.path.insert(0, str(directory))


def source_identity(root: Path, *additional: str) -> dict[str, str]:
    """Hash the actual package and local proof, policy and command inputs for replay."""
    return file_digests(root, (MANIFEST, "tools/vos/arenaplan_pin.py", *sources(root),
                               "tools/vos/jsonutil.py",
                               "tools/vos/receipts.py", "tools/vos/proofenv.py", "tools/vos/atomic.py",
                               *additional))
