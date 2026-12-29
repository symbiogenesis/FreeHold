# SPDX-License-Identifier: Apache-2.0
"""Materialize the pinned assembler for imports and offline source receipts."""

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import cast

from .jsonutil import unique_object

_REPOSITORY = "https://github.com/symbiogenesis/CheriAsm"
_PACKAGE_FILE = re.compile(r"[a-z_][a-z_0-9]*\.py|py\.typed")
_REQUIRED = {"__init__.py", "__main__.py", "asm.py", "dialect.py", "image.py", "pin.py"}


def _read(tools: Path) -> tuple[str, dict[str, str]]:
    manifest = tools / "cheriasm-pin.json"
    if manifest.is_symlink() or manifest.is_junction():
        raise ValueError("redirected CheriAsm pin")
    data = json.loads(manifest.read_bytes(), object_pairs_hook=unique_object)
    if (not isinstance(data, dict) or set(data) != {"repository", "revision", "files"}
            or data["repository"] != _REPOSITORY):
        raise ValueError("invalid CheriAsm source identity")
    revision, files = data["revision"], data["files"]
    if not isinstance(revision, str) or not re.fullmatch("[0-9a-f]{40}", revision):
        raise ValueError("expected a full CheriAsm commit ID")
    if (not isinstance(files, dict) or not _REQUIRED.issubset(files)
            or any(not _PACKAGE_FILE.fullmatch(name)
                   or not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value)
                   for name, value in files.items())):
        raise ValueError("invalid CheriAsm file inventory")
    return revision, cast("dict[str, str]", files)


def _check(package: Path, files: dict[str, str]) -> None:
    if package.is_symlink() or package.is_junction() or not package.is_dir():
        raise ValueError(f"missing or redirected CheriAsm package: {package}")
    found: set[str] = set()
    for path in package.iterdir():
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"redirected CheriAsm entry: {path}")
        if path.name == "__pycache__" and path.is_dir():
            continue
        if (path.name not in files or not path.is_file()
                or hashlib.sha256(path.read_bytes()).hexdigest() != files[path.name]):
            raise ValueError(f"unexpected or modified CheriAsm file: {path}")
        found.add(path.name)
    if missing := files.keys() - found:
        raise ValueError(f"missing CheriAsm files: {sorted(missing)}")


def verify(tools: Path) -> str:
    """Check the entire import directory offline, without executing cached code."""
    revision, files = _read(tools)
    _check(tools / "cheriasm", files)
    return revision


def _git_env() -> dict[str, str]:
    env = os.environ.copy()
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY"):
        env.pop(name, None)
    env["GIT_NO_LAZY_FETCH"] = "1"
    return env


def _repository(tools: Path, revision: str, scratch: Path) -> Path:
    if repo := os.environ.get("CHERIASM_REPO", ""):
        return Path(repo)
    root = tools.parent
    if root.parent.name == ".worktrees":
        root = root.parent.parent
    sibling = root.parent / "CheriAsm"
    if (sibling / ".git").exists() and subprocess.run(
        ["git", "--no-replace-objects", "-C", str(sibling), "cat-file", "-e", revision],
        capture_output=True, timeout=30, check=False, env=_git_env(),
    ).returncode == 0:
        return sibling
    if os.environ.get("CHERIASM_OFFLINE") == "1":
        raise ValueError(f"set CHERIASM_REPO to a local Git clone containing {revision}")
    bare = scratch / "git"
    subprocess.run(["git", "init", "--quiet", "--bare", str(bare)], check=True, timeout=30, env=_git_env())
    subprocess.run(["git", "-C", str(bare), "fetch", "--quiet", "--no-tags", "--depth=1",
                    _REPOSITORY, revision], check=True, timeout=120, env=_git_env())
    return bare


def _export(repo: Path, revision: str, staging: Path) -> None:
    def git(*args: str) -> bytes:
        return subprocess.check_output(["git", "--no-replace-objects", "-C",
                                        str(repo), *args], timeout=30, env=_git_env())

    if git("cat-file", "-t", revision).strip() != b"commit":
        raise ValueError("CheriAsm pin must name a Git commit")
    source = "src/cheriasm" if git("ls-tree", revision, "--", "src/cheriasm") else "cheriasm"
    staging.mkdir()
    for entry in git("ls-tree", "-z", f"{revision}:{source}").decode().split("\0")[:-1]:
        meta, name = entry.split("\t", 1)
        if not meta.startswith("100644 blob ") or not _PACKAGE_FILE.fullmatch(name):
            raise ValueError(f"unexpected CheriAsm Git entry: {name}")
        (staging / name).write_bytes(git("cat-file", "blob", meta.split()[2]))


def prepare(tools: Path) -> str:
    """Publish only a fully checked snapshot. Refuse to overwrite modified code."""
    revision, files = _read(tools)
    package = tools / "cheriasm"
    if package.is_symlink() or package.is_junction():
        raise ValueError(f"redirected CheriAsm package: {package}")
    # Removing a formerly tracked package can leave just its bytecode directory.
    if not package.exists() or all(p.name == "__pycache__" for p in package.iterdir()):
        with tempfile.TemporaryDirectory(prefix=".cheriasm-", dir=tools) as tmp:
            scratch = Path(tmp)
            staging = scratch / "package"
            _export(_repository(tools, revision, scratch), revision, staging)
            _check(staging, files)
            try:
                cache = package / "__pycache__"
                if cache.is_symlink() or cache.is_junction():
                    raise ValueError(f"redirected CheriAsm cache: {cache}")
                if cache.is_dir() and not (package / "__init__.py").exists():
                    cache.rename(scratch / "old")
                if package.exists():
                    package.rmdir()
                staging.rename(package)
            except OSError:
                # A concurrent bootstrap may have installed the same revision.
                if not package.is_dir():
                    raise
    _check(package, files)
    return revision
