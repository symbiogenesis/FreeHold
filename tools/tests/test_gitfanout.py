# SPDX-License-Identifier: Apache-2.0
"""The runner imports GitFanout from the verified, commit-specific cache."""

import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import gitfanout
from gitfanout import bootstrap

import gitfanout_bootstrap as pin
from tests.harness import TOOLS, Case, ensure, sandbox_tree
from tests.test_worktree import _commit
from vos import git_source, toolenv


def gitfanout_sources() -> dict[str, Path]:
    """Keep lock-site and CI-route scans on the entire imported package."""
    package = Path(gitfanout.__file__).resolve().parent
    return {f"gitfanout/{path.name}": path for path in package.glob("*.py")}


def _identity() -> None:
    root = TOOLS.parent
    revision, files = bootstrap.read(root)
    bootstrap.verify(root)
    ensure(pin.read(root) == (revision, files), "lookup differs from the verified pin")
    package = root / "out" / "gitfanout" / revision / "gitfanout"
    ensure(gitfanout_sources() == {f"gitfanout/{name}": package / name for name in files},
           "the imported package must come from the verified checkout cache")
    ensure(not (TOOLS / "gitfanout/__init__.py").exists(), "a vendored copy can shadow the pin")


def _worktree_startup() -> None:
    env = {**os.environ, "PATH": "", "GITFANOUT_OFFLINE": "1"}
    env.pop(toolenv.READY, None)
    runner = [sys.executable, "-I", "-S", "-B", str(TOOLS / "run.py")]
    help_text = subprocess.run([*runner, "worktree", "create", "--help"], env=env,
                               capture_output=True, check=False, timeout=30)
    ensure(help_text.returncode == 0 and b"--dry-run" in help_text.stdout,
           f"cached worktree startup must need only the standard library: {help_text.stderr!r}")
    for command in ("init", "integrate", "status"):
        help_text = subprocess.run([*runner, "fanout", command, "--help"], env=env,
                                   capture_output=True, check=False, timeout=30)
        ensure(help_text.returncode == 0 and b"batch" in help_text.stdout,
               f"fanout {command} must work before uv setup: {help_text.stderr!r}")
    for args in (("fanout", "complete"), ("fanout", "finish"), ("check",)):
        result = subprocess.run([*runner, *args, "--help"], env=env,
                                capture_output=True, check=False, timeout=30)
        ensure(result.returncode == 1 and b"uv is required" in result.stderr,
               f"{args} must still require the locked environment: {result.stderr!r}")


def _refused(root: Path) -> None:
    try:
        pin.prepare(root, offline=True)
    except ValueError:
        return
    raise AssertionError("accepted missing, modified or unpinned GitFanout sources")


def _minimum_git() -> None:
    with (tempfile.TemporaryDirectory() as tmp,
          patch.object(pin, "repository", side_effect=AssertionError("probed a source before checking Git"))):
        root = Path(tmp).resolve()
        (root / "tools").mkdir()
        (TOOLS / "gitfanout-pin.json").copy_into(root / "tools")
        for version in ("2.52.9.windows.1", "2.53.0-rc1", "unknown"):
            with patch.object(pin, "git", return_value=f"git version {version}".encode()) as probe:
                try:
                    pin.prepare(root)
                except ValueError as exc:
                    ensure("Git 2.53" in str(exc) and version in str(exc), "identify the incompatible Git")
                else:
                    raise AssertionError(f"bootstrap accepted Git {version}")
                probe.assert_called_once_with("version")
        for version in ("2.53.0", "2.56.1.windows.2", "3.0.0"):
            with patch.object(pin, "git", return_value=f"git version {version}".encode()):
                pin._require_git()


def _clone() -> None:
    with sandbox_tree({"file": "fixture"}) as repo, tempfile.TemporaryDirectory() as scratch:
        _commit(repo, "parent")
        revision = _commit(repo, "pinned")
        _commit(repo, "newer")
        source = git_source.repository(repo.as_uri(), revision, Path(scratch))
        state = git_source.git("-C", str(source), "rev-parse", "--is-bare-repository",
                               "--is-shallow-repository", "HEAD")
        ensure(state.splitlines() == [b"true", b"true", revision.encode()],
               "a cold bootstrap must clone just the pinned revision, without a checkout")
        ensure(git_source.git("-C", str(source), "rev-list", "HEAD").splitlines() == [revision.encode()],
               "the temporary clone must not fetch parent history")


def _prepare() -> None:
    sources = {f"src/{name}": path.read_text(encoding="utf-8") for name, path in gitfanout_sources().items()}
    with sandbox_tree(sources) as repo, tempfile.TemporaryDirectory() as directory:
        revision = _commit(repo)
        (repo / "src/gitfanout/bootstrap.py").write_bytes(b"uncommitted edits")
        root = Path(directory).resolve() / "consumer"
        manifest = root / "tools/gitfanout-pin.json"
        manifest.parent.mkdir(parents=True)
        record = json.loads((TOOLS / manifest.name).read_bytes())
        record["revision"] = revision
        manifest.write_text(json.dumps(record), encoding="utf-8")
        with patch.dict(os.environ, GITFANOUT_REPO="", GITFANOUT_OFFLINE="1"):
            _refused(root)
            repo.copy(root.parent / "GitFanout")
            worker = root / ".worktrees/fh-worker"
            (worker / "tools").mkdir(parents=True)
            manifest.copy(worker / "tools" / manifest.name)
            ensure(pin.prepare(worker) == worker / "out/gitfanout" / revision,
                   "a linked worker must find the sibling clone and prepare its own cache offline")
            bootstrap.verify(worker)
            with patch.dict(os.environ, GITFANOUT_REPO=str(repo), GIT_DIR=str(root / ".git")):
                directory_path = pin.prepare(root)
            with patch("subprocess.run", side_effect=AssertionError("offline cache invoked Git")):
                ensure(pin.prepare(root) == directory_path, "cache must work without any repository")
                package = directory_path / "gitfanout"
                extra = package / "extra.py"
                extra.write_bytes(b"")
                _refused(root)
                extra.unlink()
                (package / "bootstrap.py").unlink()
                _refused(root)
                (package / "bootstrap.py").write_bytes(b"raise AssertionError('ran unverified loader')")
                _refused(root)
                (package / "bootstrap.py").write_bytes(sources["src/gitfanout/bootstrap.py"].encode())
                (package / "manager.py").write_bytes(b"drift")
                _refused(root)
                record["revision"] = "main"
                manifest.write_text(json.dumps(record), encoding="utf-8")
                try:
                    pin.read(root)
                except ValueError:
                    return
                raise AssertionError("accepted a mutable GitFanout revision")


def _seed() -> None:
    with (tempfile.TemporaryDirectory() as tmp,
          patch.dict(os.environ, GITFANOUT_REPO="", GITFANOUT_OFFLINE="1"),
          patch("subprocess.run", side_effect=AssertionError("seeding invoked Git"))):
        primary = Path(tmp).resolve()
        worker = primary / ".worktrees/fh-offline"
        (worker / "tools").mkdir(parents=True)
        manifest = (TOOLS / "gitfanout-pin.json").copy_into(worker / "tools")
        revision, _ = pin.read(worker)
        cache = Path("out/gitfanout") / revision
        package = primary / cache / "gitfanout"
        package.mkdir(parents=True)
        for path in gitfanout_sources().values():
            path.copy_into(package)

        loader = package / "bootstrap.py"
        original = loader.read_bytes()
        loader.write_bytes(b"raise AssertionError('ran unverified primary loader')")
        _refused(worker)
        loader.write_bytes(original)
        record = json.loads(manifest.read_bytes())
        record["files"]["manager.py"] = "0" * 64
        manifest.write_text(json.dumps(record), encoding="utf-8")
        _refused(worker)
        ensure(not (worker / cache).exists(), "a seed that differs from the worker pin cannot publish")

        (TOOLS / manifest.name).copy(manifest)
        ensure(pin.prepare(worker) == worker / cache, "a fresh offline worker must own its cache")
        (package / "manager.py").write_bytes(b"drift")
        bootstrap.verify(worker)
        ensure(pin.prepare(worker) == worker / cache, "a warm worker must be independent of the primary")


def cases() -> list[Case]:
    return [Case("verified GitFanout import", _identity),
            Case("GitFanout worktree and batch startup without uv", _worktree_startup),
            Case("GitFanout minimum Git before source discovery", _minimum_git),
            Case("GitFanout exact revision clone", _clone),
            Case("GitFanout offline worker bootstrap", _seed),
            Case("GitFanout Git objects and offline cache", _prepare)]
