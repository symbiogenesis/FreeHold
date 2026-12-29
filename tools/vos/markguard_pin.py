# SPDX-License-Identifier: Apache-2.0
"""Load the reviewed MarkGuard commit from an external, verified cache."""

import hashlib
import os
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile, ZipFile

from vos.git_source import git, read_pin, repository

MANIFEST = "tools/markguard.json"
REPOSITORY = "https://github.com/symbiogenesis/MarkGuard"


def _read(root: Path) -> tuple[str, dict[str, str]]:
    return read_pin(root / MANIFEST, REPOSITORY, {"__init__.py", "__main__.py", "pin.py"})


def _verify(directory: Path, files: dict[str, str]) -> None:
    package = directory / "markguard"
    if (directory.is_symlink() or directory.is_junction()
            or package.is_symlink() or package.is_junction() or not package.is_dir()
            or list(directory.iterdir()) != [package]):
        raise ValueError(f"invalid MarkGuard cache: {directory}")
    actual = {}
    for path in package.iterdir():
        if path.is_symlink() or path.is_junction():
            raise ValueError(f"redirected MarkGuard module: {path}")
        if path.name == "__pycache__" and path.is_dir():
            continue
        if path.name not in files or not path.is_file():
            raise ValueError(f"unexpected MarkGuard entry: {path}")
        actual[path.name] = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != files:
        raise ValueError(f"MarkGuard cache differs from {MANIFEST}: {directory}")


def _archive(scratch: Path, revision: str) -> bytes:
    try:
        repo = repository(REPOSITORY, revision, scratch)
        if git("-C", str(repo), "cat-file", "-t", revision).strip() != b"commit":
            raise ValueError("the MarkGuard pin must name a commit")
        return git("-C", str(repo), "-c", "core.autocrlf=false", "archive", "--format=zip",
                   revision, "src/markguard")
    except subprocess.SubprocessError as exc:
        raise ValueError(f"cannot read MarkGuard {revision}, set MARKGUARD_REPO to a checkout "
                         "containing that commit") from exc


def prepare(root: Path) -> Path:
    """Publish a complete verified package once, checking all modules on every use."""
    revision, files = _read(root)
    cache = Path(os.environ.get("MARKGUARD_CACHE", Path.home() / ".cache/markguard")).resolve()
    directory = cache / revision
    if directory.is_symlink() or directory.is_junction():
        raise ValueError(f"redirected MarkGuard cache: {directory}")
    if not directory.exists():
        cache.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=cache) as temp:
            scratch = Path(temp)
            stage = scratch / "stage"
            package = stage / "markguard"
            package.mkdir(parents=True)
            try:
                source = ZipFile(BytesIO(_archive(scratch, revision)))
            except BadZipFile as exc:
                raise ValueError("invalid MarkGuard Git archive") from exc
            with source as archive:
                names = {item.filename for item in archive.infolist() if not item.is_dir()}
                names.discard("src/markguard/py.typed")
                if names != {f"src/markguard/{name}" for name in files}:
                    raise ValueError(f"MarkGuard commit differs from {MANIFEST}")
                for name in files:
                    (package / name).write_bytes(archive.read(f"src/markguard/{name}"))
            _verify(stage, files)
            try:
                stage.rename(directory)
            except OSError:
                # Another process can populate the same cache first.
                if not directory.is_dir():
                    raise
    _verify(directory, files)
    return directory


def activate(root: Path | None = None) -> None:
    """Select the verified import root before any MarkGuard import."""
    directory = prepare(root or Path(__file__).resolve().parents[2])
    loaded = sys.modules.get("markguard")
    if loaded is not None and loaded.__file__ != str(directory / "markguard/__init__.py"):
        raise ValueError("a different MarkGuard package is already loaded")
    if not sys.path or sys.path[0] != str(directory):
        sys.path.insert(0, str(directory))
