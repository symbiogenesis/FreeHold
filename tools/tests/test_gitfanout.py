# SPDX-License-Identifier: Apache-2.0
"""The runner imports GitFanout from the verified, commit-specific cache."""

import json
import os
import tempfile
from pathlib import Path
from unittest.mock import patch

import gitfanout

import gitfanout_bootstrap as pin
from tests.harness import TOOLS, Case, ensure, sandbox_tree
from tests.test_worktree import _commit


def gitfanout_sources() -> dict[str, Path]:
    """Keep lock-site and CI-route scans on the entire imported package."""
    package = Path(gitfanout.__file__).resolve().parent
    return {f"gitfanout/{path.name}": path for path in package.glob("*.py")}


def _identity() -> None:
    root = TOOLS.parent
    revision, files = pin.read(root)
    pin.verify(root)
    package = root / "out" / "gitfanout" / revision / "gitfanout"
    ensure(gitfanout_sources() == {f"gitfanout/{name}": package / name for name in files},
           "the imported package must come from the verified checkout cache")
    ensure(not (TOOLS / "gitfanout/__init__.py").exists(), "a vendored copy can shadow the pin")


def _refused(root: Path) -> None:
    try:
        pin.prepare(root, offline=True)
    except ValueError:
        return
    raise AssertionError("accepted missing, modified or unpinned GitFanout sources")


def _prepare() -> None:
    sources = {f"src/{name}": path.read_text(encoding="utf-8") for name, path in gitfanout_sources().items()}
    with sandbox_tree(sources) as repo, tempfile.TemporaryDirectory() as directory:
        revision = _commit(repo)
        (repo / "src/gitfanout/manager.py").write_bytes(b"uncommitted edits")
        root = Path(directory).resolve() / "consumer"
        manifest = root / "tools/gitfanout-pin.json"
        manifest.parent.mkdir(parents=True)
        record = json.loads((TOOLS / manifest.name).read_bytes())
        record["revision"] = revision
        manifest.write_text(json.dumps(record), encoding="utf-8")
        with patch.dict(os.environ, GITFANOUT_REPO="", GITFANOUT_OFFLINE="1"):
            _refused(root)
            directory_path = pin.prepare(root, repo)
            with patch.object(pin.subprocess, "run", side_effect=AssertionError("offline cache invoked Git")):
                ensure(pin.prepare(root) == directory_path, "cache must work without any repository")
                package = directory_path / "gitfanout"
                extra = package / "extra.py"
                extra.write_bytes(b"")
                _refused(root)
                extra.unlink()
                (package / "manager.py").write_bytes(b"drift")
                _refused(root)
                record["revision"] = "main"
                manifest.write_text(json.dumps(record), encoding="utf-8")
                try:
                    pin.read(root)
                except ValueError:
                    return
                raise AssertionError("accepted a mutable GitFanout revision")


def cases() -> list[Case]:
    return [Case("verified GitFanout import", _identity),
            Case("GitFanout Git objects and offline cache", _prepare)]
