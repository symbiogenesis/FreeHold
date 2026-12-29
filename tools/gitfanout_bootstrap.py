# SPDX-License-Identifier: Apache-2.0
"""Load the reviewed GitFanout package using only Python and Git."""

import hashlib
import json
import ntpath
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import cast

_REPOSITORY = "https://github.com/symbiogenesis/GitFanout"


def read(root: Path) -> tuple[str, dict[str, str]]:
    """Validate all paths and the immutable Git object ID before use."""
    pin = root / "tools" / "gitfanout-pin.json"
    if pin.is_symlink() or pin.is_junction():
        raise ValueError("redirected GitFanout pin")
    data = json.loads(pin.read_bytes())
    if (not isinstance(data, dict) or set(data) != {"repository", "revision", "files"}
            or data["repository"] != _REPOSITORY):
        raise ValueError("invalid GitFanout pin")
    revision, files = data["revision"], data["files"]
    if not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("expected a full GitFanout commit ID")
    if not isinstance(files, dict) or "__init__.py" not in files or any(
        not re.fullmatch(r"[a-z_][a-z_0-9]*\.py", name) or ntpath.isreserved(name)
        or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)
        for name, digest in files.items()
    ):
        raise ValueError("invalid GitFanout module hashes")
    return revision, cast(dict[str, str], files)


def _verify(directory: Path, files: dict[str, str]) -> None:
    package = directory / "gitfanout"
    if (package.resolve() != package or not package.is_dir()
            or set(directory.iterdir()) != {package}):
        raise ValueError(f"missing or redirected GitFanout package in {directory}")
    found: dict[str, str] = {}
    for path in package.iterdir():
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"redirected GitFanout file: {path}")
        if path.name == "__pycache__" and path.is_dir():
            continue
        if path.name not in files or not path.is_file():
            raise ValueError(f"unexpected GitFanout file: {path}")
        found[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    if found != files:
        raise ValueError(f"GitFanout cache differs from the pin: {package}")


def verify(root: Path) -> None:
    """Check an existing cache without fetching or repairing it."""
    revision, files = read(root)
    _verify(root.resolve() / "out" / "gitfanout" / revision, files)


def _git(repo: Path, *args: str) -> bytes:
    env = {k: v for k, v in os.environ.items() if k not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE"}}
    env["GIT_NO_LAZY_FETCH"] = "1"
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        stdout=subprocess.PIPE, stdin=subprocess.DEVNULL, env=env, check=True, timeout=120,
    ).stdout


def _source(root: Path, repo: Path | None, revision: str, scratch: Path, *, offline: bool) -> Path:
    if repo is not None:
        return repo
    if configured := os.environ.get("GITFANOUT_REPO", ""):
        return Path(configured)
    primary = root.parent.parent if root.parent.name == ".worktrees" else root
    sibling = primary.parent / "GitFanout"
    if (sibling / ".git").exists():
        try:
            resolved = _git(sibling, "rev-parse", "--verify", "--quiet", f"{revision}^{{commit}}")
        except subprocess.CalledProcessError:
            pass  # A local clone may not contain the selected commit yet.
        else:
            if resolved.strip() == revision.encode():
                return sibling
    if offline or os.environ.get("GITFANOUT_OFFLINE") == "1":
        raise ValueError("missing GitFanout cache, set GITFANOUT_REPO to a clone with the pinned commit")
    _git(scratch, "init", "--quiet", "--bare")
    _git(scratch, "fetch", "--quiet", "--no-tags", "--depth=1", _REPOSITORY, revision)
    return scratch


def prepare(root: Path, repo: Path | None = None, *, offline: bool = False) -> Path:
    """Publish the verified import root atomically, including on concurrent first use."""
    revision, files = read(root)
    root = root.resolve()
    directory = root / "out" / "gitfanout" / revision
    if directory.resolve() != directory:
        raise ValueError(f"redirected GitFanout cache: {directory}")
    if not directory.exists():
        directory.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
            scratch = Path(tmp)
            source = _source(root, repo, revision, scratch, offline=offline)
            tree = f"{revision}:src/gitfanout"
            inventory = _git(source, "ls-tree", "-z", "--format=%(objectmode) %(path)", tree)
            names = set(inventory.decode().removesuffix("\0").split("\0"))
            if names - {"100644 py.typed"} != {f"100644 {name}" for name in files}:
                raise ValueError("GitFanout module inventory differs from pin")
            staging = scratch / "package"
            package = staging / "gitfanout"
            package.mkdir(parents=True)
            for name in files:
                (package / name).write_bytes(_git(source, "cat-file", "blob", f"{tree}/{name}"))
            _verify(staging, files)
            try:
                staging.rename(directory)
            except OSError:
                if not directory.is_dir():
                    raise
    _verify(directory, files)
    return directory


def activate(*, offline: bool = False) -> Path:
    """Place the verified package ahead of local and installed modules."""
    directory = prepare(Path(__file__).resolve().parents[1], offline=offline)
    if not sys.path or sys.path[0] != str(directory):
        sys.path.insert(0, str(directory))
    return directory
