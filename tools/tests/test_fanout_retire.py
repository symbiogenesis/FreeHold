# SPDX-License-Identifier: Apache-2.0
"""Retirement checks ownership, ancestry, retention and interrupted removal in real Git."""

import argparse
import ast
import errno
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import deque
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from tests.test_gitfanout import gitfanout_sources
from tests.test_worktree import _commit, _git
from vos import fanout_retire as outputs
from vos.cli import memory_planner_candidates as candidates
from vos.cli import model as model_cli
from vos.cli import proofs as proofs_cli
from vos.cli.worktree import worktree
from vos.fanout_retire import retire

# Each case writes only under the sandbox or temporary directory it creates, and patches
# only inside a `with`, so the cases share no state, and a sharded run spreads them over
# every shard (vos/cli/test.py).
INDEPENDENT_CASES = True

FILES = {".gitignore": "/.worktrees/\n/out/\n", "README.md": "fixture\n"}


def _worker(root: Path) -> tuple[Path, retire.LaneRecord, str, Path]:
    base = _commit(root)
    worktree.create(root, "worker", base)
    path = root / ".worktrees" / "worker"
    return path, retire.snapshot(root, path), base, root / "out" / "fanout" / "batch" / "retained"


def _refused(action: Callable[[], object], fragment: str = "") -> None:
    try:
        action()
    except retire.RetirementError as exc:
        ensure(fragment in str(exc), f"expected {fragment!r} in {exc!r}")
    else:
        raise AssertionError(f"must refuse {fragment}")


def _retains_outputs_and_repeats() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest", return_value={"retained": []}):
        path, record, revision, archive = _worker(root)
        (path / "README.md").write_text("integrated worker contribution\n", encoding="utf-8")
        _git(path, "add", "README.md")
        _commit(path, "worker contribution")
        record = retire.snapshot(root, path)
        _git(root, "merge", "--no-ff", "-m", "integrate worker", "work/worker")
        revision = _git(root, "rev-parse", "HEAD")
        output = path / "out" / "evidence.json"
        output.parent.mkdir()
        output.write_text("important evidence\n", encoding="utf-8")
        result = retire.retire(root, record, revision, archive)
        ensure(result["status"] == "retired" and not path.exists(), "clean lane is removed")
        retained = Path(str(result["archive"])) / "checkout" / "out" / "evidence.json"
        ensure(retained.read_text(encoding="utf-8") == "important evidence\n", "ignored evidence survives")
        ensure(not _git(root, "branch", "--list", "work/worker"), "merged unchanged branch is removed")
        ensure(retire.retire(root, record, revision, archive) == result, "completed receipt resumes safely")


_RENAME = Path.rename


def _dies_moving_cache(source: Path, target: Path) -> Path:
    """`Path.rename`, except that the process dies as it would move `.ruff_cache`."""
    if source.name == ".ruff_cache":
        raise OSError("simulated process death between two retained outputs")
    return _RENAME(source, target)


def _retain_nested_cache(interrupted: bool) -> None:
    with (sandbox_tree({**FILES, "tools/keep.py": "# fixture\n"}) as root,
          patch.object(retire, "_guest", return_value={})):
        path, record, revision, archive = _worker(root)
        cache = path / "tools" / ".ruff_cache"
        (cache / "0.16.9").mkdir(parents=True)
        (cache / ".gitignore").write_text("*\n", encoding="utf-8")
        (cache / "CACHEDIR.TAG").write_text("Signature: fixture\n", encoding="utf-8")
        (cache / "0.16.9" / "entry").write_bytes(b"cached")
        (path / "out").mkdir()
        (path / "out" / "evidence.json").write_text("evidence\n", encoding="utf-8")
        listed = _git(path, "ls-files", "--others", "--ignored", "--exclude-standard",
                      "--directory").splitlines()
        ensure({"tools/.ruff_cache/", "tools/.ruff_cache/.gitignore"} <= set(listed),
               f"precondition: Git lists the directory and entries inside it, got {listed}")
        if interrupted:
            with patch.object(Path, "rename", _dies_moving_cache):
                try:
                    retire.retire(root, record, revision, archive)
                except OSError:
                    pass
                else:
                    raise AssertionError("the interruption must occur")
            ensure(cache.is_dir() and not (path / "out").exists(),
                   "precondition: one output moved before the interruption")
            planted = retire._archive(root, record, archive)[0] / "checkout" / "tools" / ".ruff_cache"
            planted.mkdir(parents=True)
            _refused(lambda: retire.retire(root, record, revision, archive), "retained output already exists")
            ensure(cache.is_dir(), "a target that existed before the pass leaves its output in place")
            planted.rmdir()
        result = retire.retire(root, record, revision, archive)
        saved = Path(str(result["archive"])) / "checkout"
        ensure(result["status"] == "retired" and not path.exists()
               and (saved / "tools" / ".ruff_cache" / "0.16.9" / "entry").read_bytes() == b"cached"
               and (saved / "tools" / ".ruff_cache" / ".gitignore").is_file()
               and (saved / "out" / "evidence.json").is_file(),
               f"the {'resumed' if interrupted else 'clean'} retention moves the directory with its entries")
        recorded = [str(saved / "out"), str(saved / "tools" / ".ruff_cache")]
        receipt = json.loads((Path(str(result["archive"])) / "retirement.json").read_text(encoding="utf-8"))
        ensure(result["retained"] == recorded and receipt["retained"] == recorded,
               f"the {'resumed' if interrupted else 'clean'} retention records each moved output once, "
               f"got {result['retained']} and {receipt['retained']}")


def _nested_ignored_directory() -> None:
    """Git lists a directory whose own `.gitignore` ignores `*`, as ruff's cache does,
    together with entries inside it: retention moves the directory once, with them; a
    retention interrupted between two outputs resumes, recording each output once,
    those moved before the interruption among them; and a target that existed before
    the pass still refuses."""
    for interrupted in (False, True):
        _retain_nested_cache(interrupted)


def _output_gone_before_resume() -> None:
    """An output named before a move the interruption prevented, and gone before the
    resumed pass, is not recorded as retained."""
    with (sandbox_tree({**FILES, "tools/keep.py": "# fixture\n"}) as root,
          patch.object(retire, "_guest", return_value={})):
        path, record, revision, archive = _worker(root)
        cache = path / "tools" / ".ruff_cache"
        cache.mkdir()
        (cache / ".gitignore").write_text("*\n", encoding="utf-8")
        receipt_path = retire._archive(root, record, archive)[0] / "retirement.json"
        with patch.object(Path, "rename", _dies_moving_cache):
            try:
                retire.retire(root, record, revision, archive)
            except OSError:
                pass
            else:
                raise AssertionError("the interruption must occur")
        target = str(receipt_path.parent / "checkout" / "tools" / ".ruff_cache")
        saved = json.loads(receipt_path.read_text(encoding="utf-8"))
        ensure(saved.get("retained") == [target] and cache.is_dir(),
               f"precondition: the output is named before its move, got {saved}")
        (cache / ".gitignore").unlink()
        cache.rmdir()
        result = retire.retire(root, record, revision, archive)
        saved = json.loads(receipt_path.read_text(encoding="utf-8"))
        ensure(result["status"] == "retired" and result["retained"] == [] and saved["retained"] == [],
               f"an output gone before the resumed pass is not recorded, got {result['retained']}")


def _native_receipt_survives_resume() -> None:
    """A retirement interrupted after its native retention resumes with the native
    outputs that pass moved still recorded: the resumed native pass no longer finds
    them, so its own evidence is added after theirs, each output once, even one both
    passes name, and the outputs it defers, which stay in place, are the ones it
    reports."""
    moved_to = "/native/fanout-retained/b/worker"
    lane, log = f"{moved_to}/lane", f"{moved_to}/logs/model-build-worker.log"
    first = {"archive": moved_to, "retained": [lane], "deferred": []}
    later = {"archive": first["archive"], "retained": [log, lane],
             "deferred": [{"path": "/native/logs/legacy-worker.log", "reason": "unrecognized output layout"}]}
    with (sandbox_tree(FILES) as root,
          patch.object(retire, "_guest", side_effect=[dict(first), dict(later)]) as native):
        path, record, revision, archive = _worker(root)
        receipt_path = retire._archive(root, record, archive)[0] / "retirement.json"
        with patch.object(retire, "_retain_host", side_effect=OSError("simulated process death")):
            try:
                retire.retire(root, record, revision, archive)
            except OSError:
                pass
            else:
                raise AssertionError("the interruption must occur")
        saved = json.loads(receipt_path.read_text(encoding="utf-8"))
        ensure(path.exists() and saved["native"] == first,
               f"precondition: the interrupted pass recorded its native outputs, got {saved}")
        result = retire.retire(root, record, revision, archive)
        saved = json.loads(receipt_path.read_text(encoding="utf-8"))
        expected = {**later, "retained": [lane, log]}
        ensure(native.call_count == 2 and result["status"] == "retired"
               and result["native"] == expected and saved["native"] == expected,
               f"the resumed receipt keeps the native outputs the first pass moved, got {result['native']}")


def _dirty_and_unintegrated() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest") as native:
        path, record, revision, archive = _worker(root)
        (path / "untracked.txt").write_text("unfinished", encoding="utf-8")
        _refused(lambda: retire.retire(root, record, revision, archive), "dirty")
        (path / "untracked.txt").unlink()
        (path / "README.md").write_text("modified", encoding="utf-8")
        _refused(lambda: retire.retire(root, record, revision, archive), "dirty")
        _git(path, "add", "README.md")
        _commit(path)
        new_record = retire.snapshot(root, path)
        _refused(lambda: retire.retire(root, new_record, revision, archive))
        ensure(path.exists(), "unmerged work remains")
        native.assert_not_called()


def _changed_identity_and_locked() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest") as native:
        path, record, revision, archive = _worker(root)
        _git(root, "worktree", "lock", str(path))
        _refused(lambda: retire.retire(root, record, revision, archive), "locked")
        _git(root, "worktree", "unlock", str(path))
        _git(path, "branch", "-m", "changed-worker")
        _refused(lambda: retire.retire(root, record, revision, archive), "changed")
        native.assert_not_called()


def _host_owned_and_outside() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest") as native:
        path, record, revision, archive = _worker(root)
        result = retire.retire(root, replace(record, owned=False), revision, archive)
        ensure(result["status"] == "retained-host-managed" and path.exists(), "host lifecycle is retained")
        _refused(lambda: retire.retire(root, record, revision, root / "unowned"), "retention destination")
        outside = root / "native-managed"
        _git(root, "worktree", "add", "--detach", str(outside), revision)
        (root / ".gitignore").write_text(FILES[".gitignore"] + "/native-managed/\n", encoding="utf-8")
        _refused(lambda: retire.snapshot(root, outside), "direct child")
        saved = retire.snapshot(root, outside, owned=False)
        ensure(not saved.owned, "host-owned handoff is accepted outside default root")
        native.assert_not_called()


def _nested_repository() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest") as native:
        path, record, revision, archive = _worker(root)
        nested = path / "out" / "other-repo"
        nested.mkdir(parents=True)
        _git(nested, "init", "-q")
        _refused(lambda: retire.retire(root, record, revision, archive), "nested repository")
        ensure(nested.exists(), "ignored nested repository remains")
        native.assert_not_called()


def _interrupted_after_git_remove() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest", return_value={}):
        path, record, revision, archive = _worker(root)
        original = retire._write

        def interrupted(destination: Path, receipt: dict[str, object]) -> None:
            if receipt["phase"] == "removed":
                raise OSError("simulated process death after worktree removal")
            original(destination, receipt)

        with patch.object(retire, "_write", side_effect=interrupted):
            try:
                retire.retire(root, record, revision, archive)
            except OSError:
                pass
            else:
                raise AssertionError("interruption must occur")
        ensure(not path.exists() and bool(_git(root, "branch", "--list", "work/worker")), "removal receipt precedes Git")
        result = retire.retire(root, record, revision, archive)
        ensure(result["status"] == "retired", "resume can finish only the recorded branch")


def _branch_moved_after_removal() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest", return_value={}):
        path, record, revision, archive = _worker(root)
        original = retire._git

        def refused_branch(where: Path, *args: str, allowed: tuple[int, ...] = (0,)) -> bytes:
            if args[:2] == ("branch", "-d"):
                raise retire.RetirementError("simulated branch deletion refusal")
            return original(where, *args, allowed=allowed)

        with patch.object(retire, "_git", side_effect=refused_branch):
            _refused(lambda: retire.retire(root, record, revision, archive), "deletion refusal")
        ensure(not path.exists(), "non-forced branch refusal keeps the branch and receipt")
        changed = _commit(root)
        _git(root, "branch", "-f", "work/worker", changed)
        _refused(lambda: retire.retire(root, record, changed, archive), "branch changed")
        ensure(bool(_git(root, "branch", "--list", "work/worker")), "changed branch is retained")


def _missing_without_receipt() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest") as native:
        path, record, revision, archive = _worker(root)
        _git(root, "worktree", "remove", str(path))
        _refused(lambda: retire.retire(root, record, revision, archive), "no durable removal receipt")
        ensure(bool(_git(root, "branch", "--list", "work/worker")), "unrecorded disappearance cannot prune")
        native.assert_not_called()


def _symlink_escape() -> None:
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest") as native:
        path, record, revision, archive = _worker(root)
        outside = root / "external"
        outside.mkdir()
        (outside / "valuable.txt").write_text("preserve", encoding="utf-8")
        (path / "out").symlink_to(outside, target_is_directory=True)
        _refused(lambda: retire.retire(root, record, revision, archive))
        ensure((outside / "valuable.txt").exists(), "escaping link target is never touched")
        native.assert_not_called()


def _records() -> None:
    with sandbox_tree(FILES) as root:
        _, record, _, _ = _worker(root)
        ensure(retire.validate_record(asdict(record)) == record, "saved record validates")
        _refused(lambda: retire.validate_record({**asdict(record), "owned": "yes"}), "ownership")
        _refused(lambda: retire.validate_record({**asdict(record), "lane": "../escape"}), "lane name")
        _refused(lambda: retire.validate_record({**asdict(record), "head": "HEAD"}), "commit")


def _hold(fd: int) -> None:
    """Take the nonblocking exclusive `flock` a native run holds on `fd`, as the cases
    below do to stand in for an active run. POSIX-only, so these cases are the
    guest's and win32 is refused before the deferred import."""
    if sys.platform == "win32":
        raise AssertionError("flock is POSIX-only; the native lock cases run in the guest")
    import fcntl
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _native_outputs_and_lock() -> None:
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane = root / "build" / "lane-worker"
        logs = root / "logs"
        lane.mkdir(parents=True)
        logs.mkdir()
        (lane / "result.bin").write_bytes(b"proof")
        (logs / "model-build-worker.log").write_text("log", encoding="utf-8")
        other = logs / "build-other.log"
        other.write_text("unrelated", encoding="utf-8")
        lock = lane / "model.lock"
        lock.write_text("", encoding="utf-8")
        with lock.open() as handle:
            _hold(handle.fileno())
            _refused(lambda: outputs.retain_native("worker", str(lane), str(logs), "a" * 20), "lock is active")
        ensure((lane / "result.bin").exists(), "locked native lane is unchanged")
        result = outputs.retain_native("worker", str(lane), str(logs), "a" * 20)
        archive = Path(str(result["archive"]))
        ensure(not lane.exists() and (archive / "lane" / "result.bin").read_bytes() == b"proof", "native build retained")
        ensure((archive / "logs" / "model-build-worker.log").exists() and other.exists(), "only lane logs moved")
        ensure(outputs.retain_native("worker", str(lane), str(logs), "a" * 20)["retained"] == [], "native retry is idempotent")


def _native_directory_lock() -> None:
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane = root / "build" / "lane-worker"
        proofs = lane / "proof-gate"
        proofs.mkdir(parents=True)
        fd = os.open(proofs, os.O_RDONLY)
        try:
            _hold(fd)
            _refused(lambda: outputs.retain_native("worker", str(lane), str(root / "logs"), "b" * 20), "lock is active")
        finally:
            os.close(fd)
        ensure(proofs.exists(), "proof directory lock protects native outputs")


def _native_linked_proof_workspace() -> None:
    """`proofs.workspace` resolves the lane's `proof-gate`, so through a relative link
    the gate flocks a directory whose name retirement does not hold: the link itself
    is selected and refused, idle or held."""
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane = root / "build" / "lane-worker"
        target = lane / "proof-gate-real"
        target.mkdir(parents=True)
        (lane / "proof-gate").symlink_to("proof-gate-real", target_is_directory=True)
        held = (lane / "proof-gate").resolve()
        ensure(held == target, "precondition: the gate's resolved workspace is the link's target")
        fd = os.open(held, os.O_RDONLY)
        try:
            _hold(fd)
            _refused(lambda: outputs.retain_native("worker", str(lane), str(root / "logs"), "5" * 20),
                     "redirects")
        finally:
            os.close(fd)
        _refused(lambda: outputs.retain_native("worker", str(lane), str(root / "logs"), "5" * 20),
                 "redirects")
        ensure(target.is_dir() and (lane / "proof-gate").is_symlink(), "a linked workspace stays in place")


def _lock_taken_late(name: str) -> None:
    """Create and take the lane's `name` just after the selection first walks the lane."""
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane = root / "build" / "lane-worker"
        lane.mkdir(parents=True)
        (lane / "result.bin").write_bytes(b"proof")
        late, walk = lane / name, outputs._tree_safe
        held: list[int] = []

        def racing(path: Path, *, checkout: bool = False) -> list[Path]:
            found = walk(path, checkout=checkout)
            if path == lane and not held:
                if late.suffix == ".lock":
                    late.write_text("", encoding="utf-8")
                else:
                    late.mkdir()
                held.append(os.open(late, os.O_RDONLY))
                _hold(held[-1])
            return found

        try:
            with patch.object(outputs, "_tree_safe", side_effect=racing):
                _refused(lambda: outputs.retain_native("worker", str(lane), str(root / "logs"), "6" * 20),
                         f"native output locks changed while retirement took them: {late}")
        finally:
            for fd in held:
                os.close(fd)
        ensure((lane / "result.bin").exists(), f"a lane whose {name} was taken late stays in place")


def _native_locks_taken_late() -> None:
    """A producer that creates and takes a lock once the selection has walked the lane,
    a `*.lock` file or the proof workspace, is seen by the selection repeated under the
    held locks, and the lane stays in place."""
    for name in ("late.lock", "proof-gate"):
        _lock_taken_late(name)


def _native_hard_linked_locks() -> None:
    """A lane-local uv cache hard-links the files it installs, `*.lock` files among
    them, so two selected paths can name one file: retirement locks it once and the
    idle lane retires, while a producer holding it through either link refuses it. The
    oracle family's locks, selected outside the lane, are held once the same way."""
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane = root / "build" / "lane-worker"
        cached = lane / "uv-cache" / "archive-v0" / "entry" / "empty_template_renv.lock"
        installed = lane / "venv-model" / "lib" / "pre_commit" / "empty_template_renv.lock"
        for folder in (cached.parent, installed.parent):
            folder.mkdir(parents=True)
        cached.write_text("", encoding="utf-8")
        os.link(cached, installed)
        ensure(cached.stat().st_ino == installed.stat().st_ino, "precondition: the two links name one file")
        # Positive control: flock belongs to the open file description, so a lock
        # taken through one link excludes a second description through the other,
        # even within one process.
        with cached.open() as first, installed.open() as second:
            _hold(first.fileno())
            try:
                _hold(second.fileno())
            except BlockingIOError:
                pass
            else:
                raise AssertionError("precondition: two descriptions of one file exclude each other")
        for link in (cached, installed):
            with link.open() as handle:
                _hold(handle.fileno())
                _refused(lambda: outputs.retain_native("worker", str(lane), str(root / "logs"), "7" * 20),
                         "native output lock is active")
            ensure(cached.exists() and installed.exists(), f"a lock held through {link} keeps the lane in place")
        result = outputs.retain_native("worker", str(lane), str(root / "logs"), "7" * 20)
        saved = Path(str(result["archive"])) / "lane"
        ensure(not lane.exists() and (saved / cached.relative_to(lane)).stat().st_ino
               == (saved / installed.relative_to(lane)).stat().st_ino,
               "the idle lane retires with both links to its lock")
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        build, logs = root / "build", root / "logs"
        lane = build / "lane-worker"
        lane.mkdir(parents=True)
        logs.mkdir()
        log = logs / "oracle-build-worker.log"
        log.write_text("oracle", encoding="utf-8")
        unkeyed = outputs.env._lock_path(build / outputs.env.ORACLE_TREE)
        edition = outputs.env._lock_path(build / f"sail-{outputs.env.SAIL_VERSION}" / outputs.env.ORACLE_TREE)
        edition.parent.mkdir()
        unkeyed.write_text("", encoding="utf-8")
        os.link(unkeyed, edition)
        ensure({unkeyed, edition} <= outputs._native_locks([], lane, oracle=True),
               "precondition: the oracle family's selection names both links")
        result = outputs.retain_native("worker", str(lane), str(logs), "7b" * 10)
        ensure((Path(str(result["archive"])) / "logs" / log.name).exists() and not log.exists()
               and unkeyed.exists() and edition.exists(),
               "an oracle lock reached through two links does not refuse its own retirement")


def _native_lock_replaced_late() -> None:
    """A producer that replaces a lock retirement holds and takes the new file is not
    excluded by retirement's descriptor on the old one: the repeated selection compares
    the file each lock names, not only its path, and the lane stays in place."""
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane = root / "build" / "lane-worker"
        lane.mkdir(parents=True)
        (lane / "result.bin").write_bytes(b"proof")
        lock, walk = lane / "model.lock", outputs._tree_safe
        lock.write_text("", encoding="utf-8")
        walks: list[Path] = []
        held: list[int] = []

        def racing(path: Path, *, checkout: bool = False) -> list[Path]:
            walks.append(path)
            if walks.count(lane) == 2:
                lock.unlink()
                lock.write_text("", encoding="utf-8")
                held.append(os.open(lock, os.O_RDONLY))
                _hold(held[-1])
            return walk(path, checkout=checkout)

        try:
            with patch.object(outputs, "_tree_safe", side_effect=racing):
                _refused(lambda: outputs.retain_native("worker", str(lane), str(root / "logs"), "9" * 20),
                         f"native output locks changed while retirement took them: {lock}")
        finally:
            for fd in held:
                os.close(fd)
        ensure(len(held) == 1, "precondition: the lock was replaced as the selection was repeated")
        ensure((lane / "result.bin").exists(), "a lane whose lock was replaced late stays in place")


# Root lists any directory through CAP_DAC_OVERRIDE and CAP_DAC_READ_SEARCH, bits 1 and
# 2, so the child first drops both from its effective set with capget and capset under
# _LINUX_CAPABILITY_VERSION_3, whose data is two (effective, permitted, inheritable)
# triples of 32-bit words, capabilities 0 to 31 first; an unprivileged runner holds
# neither bit. The child then seals a lane directory holding a producer's held lock and
# reports the checkout walk's and retirement's verdicts, then seals an oracle edition
# directory holding an oracle build's held lock and reports retirement's verdict on a
# lane whose oracle log would move.
_UNLISTABLE_PROBE = """
import ctypes
import fcntl
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import gitfanout_bootstrap
gitfanout_bootstrap.activate(offline=True)
from vos import fanout_retire as outputs
from vos.fanout_retire import retire

libc = ctypes.CDLL(None, use_errno=True)
header, data = (ctypes.c_uint32 * 2)(0x20080522, 0), (ctypes.c_uint32 * 6)()
if libc.capget(header, data) != 0:
    raise OSError(ctypes.get_errno(), "capget")
data[0] &= ~0b110
if libc.capset(header, data) != 0:
    raise OSError(ctypes.get_errno(), "capset")
work = Path(sys.argv[1]).resolve()
build, logs = work / "build", work / "logs"
lane = build / "lane-worker"
sealed = lane / "sealed"
sealed.mkdir(parents=True)
logs.mkdir()
lock = sealed / "producer.lock"
lock.write_text("", encoding="utf-8")
producer = os.open(lock, os.O_RDONLY)
fcntl.flock(producer, fcntl.LOCK_EX | fcntl.LOCK_NB)
sealed.chmod(0)
found = {}
try:
    os.listdir(sealed)
    found["control"] = "listed"
except PermissionError:
    found["control"] = "unlistable"


def outcome(action):
    try:
        action()
    except retire.RetirementError as exc:
        return f"refused: {exc}"
    return "accepted"


try:
    found["checkout"] = outcome(lambda: outputs._tree_safe(lane, checkout=True))
    with patch.object(outputs.env, "filesystem", return_value="ext4"):
        found["native"] = outcome(lambda: outputs.retain_native("worker", str(lane), str(logs), "8" * 20))
    found["in-place"] = lane.is_dir()
finally:
    for path in (sealed, build / "fanout-retained" / ("8" * 20) / "worker" / "lane" / "sealed"):
        if path.is_dir():
            path.chmod(0o755)
    os.close(producer)
edition = build / f"sail-{outputs.env.SAIL_VERSION}"
edition.mkdir()
log = logs / "oracle-build-oracle.log"
log.write_text("oracle", encoding="utf-8")
lock = outputs.env._lock_path(edition / outputs.env.ORACLE_TREE)
lock.write_text("", encoding="utf-8")
builder = os.open(lock, os.O_RDONLY)
fcntl.flock(builder, fcntl.LOCK_EX | fcntl.LOCK_NB)
edition.chmod(0)
try:
    try:
        os.listdir(edition)
        found["edition-control"] = "listed"
    except PermissionError:
        found["edition-control"] = "unlistable"
    with patch.object(outputs.env, "filesystem", return_value="ext4"):
        found["oracle"] = outcome(lambda: outputs.retain_native("oracle", str(build / "lane-oracle"),
                                                               str(logs), "9" * 20))
    found["oracle-log-in-place"] = log.is_file()
finally:
    edition.chmod(0o755)
    os.close(builder)
print(json.dumps(found))
"""


def _native_unlistable_directory() -> None:
    """A directory the walk cannot list may hold a nested repository or a producer's
    lock, so the checkout walk and the native selection refuse it, naming it, rather
    than passing over it and moving a lane whose lock is held; an oracle edition
    directory the family's selection cannot list refuses the same way, and the lane's
    oracle log stays in place."""
    with tempfile.TemporaryDirectory(prefix="vos-test-") as work:
        done = subprocess.run([sys.executable, "-c", _UNLISTABLE_PROBE, work],
                              capture_output=True, encoding="utf-8", errors="replace",
                              check=False, timeout=120, env={**os.environ, "PYTHONPATH": str(TOOLS)})
    ensure(done.returncode == 0, f"the unlistable-directory probe must answer: {done.stderr[-800:]!r}")
    found = json.loads(done.stdout)
    ensure(found["control"] == "unlistable", f"precondition: the probe cannot list the sealed directory, got {found}")
    for key in ("checkout", "native"):
        ensure(str(found[key]).startswith("refused: directory cannot be listed: ")
               and str(found[key]).endswith("/lane-worker/sealed (Permission denied)"),
               f"the {key} walk refuses naming the unlistable directory, got {found[key]}")
    ensure(found["in-place"], f"a lane with an unlistable directory stays in place, got {found}")
    ensure(found["edition-control"] == "unlistable",
           f"precondition: the probe cannot list the oracle edition directory, got {found}")
    ensure(str(found["oracle"]).startswith("refused: directory cannot be listed: ")
           and str(found["oracle"]).endswith(f"/build/sail-{outputs.env.SAIL_VERSION} (Permission denied)")
           and found["oracle-log-in-place"],
           f"the oracle family's selection refuses naming the unlistable edition, got {found}")


def _venv_links_and_target_locks() -> None:
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane = root / "build" / "lane-worker"
        library = lane / "venv-linux" / "lib"
        library.mkdir(parents=True)
        (library.parent / "lib64").symlink_to("lib", target_is_directory=True)
        lock = library / "active.lock"
        lock.write_text("", encoding="utf-8")
        with lock.open() as handle:
            _hold(handle.fileno())
            _refused(lambda: outputs.retain_native("worker", str(lane), str(root / "logs"), "c" * 20),
                     "lock is active")
        result = outputs.retain_native("worker", str(lane), str(root / "logs"), "c" * 20)
        saved = Path(str(result["archive"])) / "lane" / "venv-linux"
        ensure((saved / "lib64").is_symlink() and (saved / "lib64").resolve() == saved / "lib",
               "relative environment link and target survive together")
    with sandbox_tree(FILES) as root, patch.object(retire, "_guest", return_value={}):
        path, record, revision, archive = _worker(root)
        library = path / "out" / "venv-linux" / "lib"
        library.mkdir(parents=True)
        (library.parent / "lib64").symlink_to("lib", target_is_directory=True)
        result = retire.retire(root, record, revision, archive)
        saved = Path(str(result["archive"])) / "checkout" / "out" / "venv-linux"
        ensure((saved / "lib64").resolve() == saved / "lib", "checkout environment link retained")


def _log_inventory_covers_callers() -> None:
    stems: set[str] = set()
    for path in (TOOLS / "vos").rglob("*.py"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for call in ast.walk(tree):
            if not isinstance(call, ast.Call) or not isinstance(call.func, ast.Attribute):
                continue
            if call.func.attr != "log" or not call.args:
                continue
            argument = call.args[0]
            candidates = [argument.body, argument.orelse] if isinstance(argument, ast.IfExp) else [argument]
            stems.update(item.value for item in candidates
                         if isinstance(item, ast.Constant) and isinstance(item.value, str))
    ensure(stems <= outputs._LOG_STEMS, f"unclassified Environment.log callers: {stems - outputs._LOG_STEMS}")


def _native_exact_log_ownership() -> None:
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane, logs = root / "build" / "lane-worker", root / "logs"
        lane.mkdir(parents=True)
        logs.mkdir()
        for name in ("model-build-worker.log", "model-build-worker.json", "model-build-fast-worker.log",
                     "model-build-fast-worker.json", "build-other-worker.log", "model-build-other-worker.log"):
            (logs / name).write_text(name, encoding="utf-8")
        result = outputs.retain_native("worker", str(lane), str(logs), "d" * 20,
                                      ["worker", "fast-worker", "other-worker"])
        saved = Path(str(result["archive"])) / "logs"
        ensure((saved / "model-build-worker.log").exists() and (saved / "model-build-worker.json").exists(),
               "the exact model log and SHA-bound receipt travel together")
        ensure(all((logs / name).exists() for name in ("model-build-fast-worker.log", "model-build-fast-worker.json",
                                                      "build-other-worker.log", "model-build-other-worker.log")),
               "ambiguous and unknown suffix matches remain untouched")
        deferred = str(result["deferred"])
        ensure("registered peer" in deferred and "build-other-worker.log" in deferred,
               "ambiguities and unknown historical outputs are explicit evidence")


def _native_log_directories_and_companions() -> None:
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane, logs = root / "build" / "lane-worker", root / "logs"
        lane.mkdir(parents=True)
        relative = ["worker/composer-reference", "worker/copy-service", "worker/supervisor",
                    "lane-worker/admission-reference", "sail-assist-worker/session/attempt-0001",
                    "sail-modular-worker-" + "a" * 32]
        for name in relative:
            folder = logs / name
            folder.mkdir(parents=True)
            (folder / "evidence.bin").write_bytes(b"evidence")
        for name in ("model-build-fast-worker.log", "model-build-fast-worker.json",
                     "testrig-worker.log", "testrig-worker.trace", "testrig-worker.log.lock",
                     "sail-isla-provision-00-worker.log", "sail-isla-qualify-100-worker.log"):
            (logs / name).write_text(name, encoding="utf-8")
        result = outputs.retain_native("worker", str(lane), str(logs), "e" * 20)
        saved = Path(str(result["archive"])) / "logs"
        ensure(all((saved / name / "evidence.bin").read_bytes() == b"evidence" for name in relative),
               "all current log directory layouts retain their full contents")
        ensure((saved / "testrig-worker.trace").exists() and (saved / "testrig-worker.log.lock").exists(),
               "RVFI trace and native log lock sidecars are retained")
        ensure((saved / "model-build-fast-worker.json").exists()
               and (saved / "sail-isla-qualify-100-worker.log").exists(), "dynamic logs and receipts are retained")
        ensure(not result["deferred"], "complete unambiguous inventory has no deferred outputs")


def _native_log_locks_and_peer_directories() -> None:
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane, logs = root / "build" / "lane-worker", root / "logs"
        lane.mkdir(parents=True)
        logs.mkdir()
        lock = logs / "testrig-worker.log.lock"
        lock.write_text("", encoding="utf-8")
        with lock.open() as handle:
            _hold(handle.fileno())
            _refused(lambda: outputs.retain_native("worker", str(lane), str(logs), "f" * 20), "lock is active")
        folder = logs / "worker" / "supervisor"
        folder.mkdir(parents=True)
        fd = os.open(folder, os.O_RDONLY)
        try:
            _hold(fd)
            _refused(lambda: outputs.retain_native("worker", str(lane), str(logs), "f" * 20), "lock is active")
        finally:
            os.close(fd)
        shared = logs / "sail-assist-worker"
        shared.mkdir()
        (shared / "evidence.bin").write_bytes(b"retain")
        result = outputs.retain_native("worker", str(lane), str(logs), "f" * 20,
                                      ["worker", "sail-assist-worker"])
        ensure((shared / "evidence.bin").exists() and "registered peer" in str(result["deferred"]),
               "a peer's nested log namespace protects an overlapping output directory")


def _native_oracle_locks_of_every_edition() -> None:
    """A lane's oracle log is moved only while no oracle build holds its tree: the log's
    name says neither which Sail edition's checkout wrote it nor which oracle pin."""
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        build, logs = root / "build", root / "logs"
        lane = build / "lane-worker"
        lane.mkdir(parents=True)
        logs.mkdir()
        log = logs / "oracle-build-worker.log"
        log.write_text("oracle", encoding="utf-8")
        family = outputs.env.ORACLE_TREE.rsplit("-", 1)[0]
        for edition, tree in (("sail-0.0.1", outputs.env.ORACLE_TREE),
                              (f"sail-{outputs.env.SAIL_VERSION}", outputs.env.ORACLE_TREE),
                              ("sail-0.0.1", f"{family}-00000000"),
                              (".", f"{family}-00000000")):
            lock = outputs.env._lock_path(build / edition / tree)
            lock.parent.mkdir(exist_ok=True)
            lock.write_text("", encoding="utf-8")
            with lock.open() as handle:
                _hold(handle.fileno())
                _refused(lambda: outputs.retain_native("worker", str(lane), str(logs), "0a" * 10),
                         "native output lock is active")
            ensure(log.exists() and lane.exists(),
                   f"an oracle build of {tree} under {edition} keeps the lane's log and "
                   "outputs in place")
        result = outputs.retain_native("worker", str(lane), str(logs), "0a" * 10)
        saved = Path(str(result["archive"])) / "logs" / log.name
        ensure(saved.read_text(encoding="utf-8") == "oracle" and not log.exists(),
               "with no oracle build running, the lane's oracle log travels with it")


def _persistence_campaign_lock() -> None:
    """The emulator flocks its block images inside the campaign's output, which the
    retirement does not open; the corpus command's live campaign is seen through the
    `persistence.lock` the campaign holds in its corpus directory, and a finished one
    retires with its images and that lock. The stand-in emulator writes its image,
    attempts the retirement and returns no verdict, which ends the campaign."""
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        e = outputs.env.Environment(TOOLS.parent, TOOLS.parent / "model", root / "build", root / "logs",
                                   "worker", 4, 4096, 2, 2)
        seen: list[str] = []

        def emulator(argv: list[str], **_: object) -> subprocess.CompletedProcess[str]:
            Path(argv[argv.index("--blkdev-image-create") + 1]).write_bytes(b"image")
            try:
                outputs.retain_native("worker", str(e.lane_root), str(root / "logs"), "3" * 20)
            except retire.RetirementError as exc:
                seen.append(str(exc))
            return subprocess.CompletedProcess(argv, 1, "", "")

        with (patch.object(model_cli.block_persistence, "producer_identity", return_value={}),
              patch.object(model_cli.block_persistence, "subprocess",
                           SimpleNamespace(run=emulator, TimeoutExpired=subprocess.TimeoutExpired)),
              redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO())):
            ensure(model_cli._corpus_persistence(e, e.lane_root / "corpus", 30) == 1,
                   "the stand-in emulator's missing verdict ends the campaign")
        ensure(seen == [f"native output lock is active: {e.lane_root / 'corpus' / 'persistence.lock'}"],
               f"a retirement during the campaign refuses on its directory's lock, got {seen}")
        result = outputs.retain_native("worker", str(e.lane_root), str(root / "logs"), "3" * 20)
        saved = Path(str(result["archive"])) / "lane" / "corpus"
        ensure(len(list(saved.glob("persistence-*/durable.img"))) == 1
               and (saved / "persistence.lock").is_file() and not e.lane_root.exists(),
               "after the campaign the lane retires with its images and its lock")


def _idealloc_build_lock() -> None:
    """Cargo flocks `.cargo-lock` and `.package-cache` inside the idealloc build's
    output, names the retirement does not select; a live candidate run is seen through
    the `<output>.lock` it holds beside that output from its build through its
    evidence, and a finished one retires."""
    with sandbox_tree(FILES) as root, patch.object(outputs.env, "filesystem", return_value="ext4"):
        lane = root / "build" / "lane-worker"
        output = lane / "memory-planner-idealloc"
        checkout = root / "checkout"
        (checkout / candidates.BRIDGE_PATH).parent.mkdir(parents=True)
        (checkout / candidates.PIN_PATH).parent.mkdir(parents=True)
        sources = {"Cargo.lock": "version = 3\npackage = []\n",
                   "Cargo.toml": '[workspace]\nmembers = ["coreba"]\n',
                   "coreba/Cargo.toml": '[package]\nname = "coreba"\nversion = "0.0.0"\n'}
        pin = {"schema": candidates.PIN_SCHEMA, "commit": "0" * 40, "license": "fixture",
               "files": [{"path": name, "sha256": hashlib.sha256(text.encode()).hexdigest()}
                         for name, text in sources.items()],
               "cargo_lock": "idealloc.Cargo.lock", "cargo_lock_overrides": {}}
        (checkout / candidates.PIN_PATH).write_text(json.dumps(pin), encoding="utf-8")
        (checkout / candidates.PIN_PATH).with_name("idealloc.Cargo.lock").write_text(
            sources["Cargo.lock"], encoding="utf-8")
        (checkout / candidates.BRIDGE_PATH).write_bytes((TOOLS.parent / candidates.BRIDGE_PATH).read_bytes())
        for name, text in sources.items():
            source = output / "upstream" / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text(text, encoding="utf-8")
        seen: list[str] = []

        def cargo(*_: object) -> tuple[str, dict[str, str], dict[str, str]]:
            lock = output / "target" / "release" / ".cargo-lock"
            lock.parent.mkdir(parents=True)
            lock.write_text("", encoding="utf-8")
            with lock.open() as handle:
                _hold(handle.fileno())
                try:
                    outputs.retain_native("worker", str(lane), str(root / "logs"), "4" * 20)
                except retire.RetirementError as exc:
                    seen.append(str(exc))
            raise ValueError("the stand-in toolchain stops the build")

        demo = argparse.Namespace(action="demo", instance=None, baseline=None, timeout=30, iterations=1)
        with (patch.object(candidates, "native_output", side_effect=lambda _, path: path),
              patch.object(candidates, "rust_environment", side_effect=cargo)):
            stopped = False
            try:
                candidates.run(demo, checkout, output)
            except ValueError as exc:
                stopped = "stand-in" in str(exc)
            ensure(stopped, "the stand-in toolchain ends the build")
        ensure(seen == [f"native output lock is active: {lane / 'memory-planner-idealloc.lock'}"],
               f"a retirement during the build refuses on its output lock, got {seen}")
        result = outputs.retain_native("worker", str(lane), str(root / "logs"), "4" * 20)
        saved = Path(str(result["archive"])) / "lane" / "memory-planner-idealloc"
        ensure((saved / "target" / "release" / ".cargo-lock").exists() and not lane.exists(),
               "after the build the lane retires with its outputs")


# The descriptor limit is process-wide, so it is lowered in a child: lowered here, it
# would bind every module the runner's worker process takes next. The child builds a
# lane with four directories per descriptor, a second lane with two lock files per
# descriptor and a third whose root and lock files take every free descriptor, then
# reports each outcome as a string, an OSError by its errno.
_DESCRIPTOR_PROBE = """
import fcntl
import json
import os
import resource
import sys
from pathlib import Path
from unittest.mock import patch

import gitfanout_bootstrap
gitfanout_bootstrap.activate(offline=True)
from vos import env
from vos import fanout_retire as outputs
from vos.fanout_retire import retire

root, limit = Path(sys.argv[1]).resolve(), int(sys.argv[2])
build, logs = root / "build", root / "logs"
logs.mkdir(parents=True)
lane = build / "lane-worker"
for index in range(4 * limit):
    (lane / "opam" / f"package-{index:04}" / "lib").mkdir(parents=True)
(lane / "proof-gate").mkdir()
crowded = build / "lane-crowded"
crowded.mkdir()
for index in range(2 * limit):
    (crowded / f"run-{index:04}.lock").write_text("", encoding="utf-8")
resource.setrlimit(resource.RLIMIT_NOFILE, (limit, resource.getrlimit(resource.RLIMIT_NOFILE)[1]))
found = {"limit": resource.getrlimit(resource.RLIMIT_NOFILE)[0]}


def outcome(name, batch):
    try:
        outputs.retain_native(name, str(build / f"lane-{name}"), str(logs), batch)
    except retire.RetirementError as exc:
        return f"refused: {exc}"
    except OSError as exc:
        return f"OSError {exc.errno}"
    return "retired"


def free():
    # The descriptors below the limit not yet open; the listing's own is about to close.
    names = os.listdir("/proc/self/fd")
    return limit - (sum(int(name) < limit for name in names) - 1)


# Positive control: a descriptor held on every directory of this lane exceeds the lowered limit.
held = []
try:
    for path in [lane, *(path for path in outputs._tree_safe(lane)
                         if path.is_dir() or path.name.endswith(".lock"))]:
        held.append(os.open(path, os.O_RDONLY))
    found["control"] = "opened"
except OSError as exc:
    found["control"] = f"OSError {exc.errno}"
finally:
    for fd in held:
        os.close(fd)
with patch.object(outputs.env, "filesystem", return_value="ext4"):
    handle = env.hold_lock(lane / "opam" / "package-0001" / "lib" / "cache", "a nested producer")
    found["nested"] = outcome("worker", "1" * 20)
    handle.close()
    fd = os.open(lane / "proof-gate", os.O_RDONLY)
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    found["directory"] = outcome("worker", "1" * 20)
    os.close(fd)
    found["held-in-place"] = lane.is_dir()
    found["retired"] = outcome("worker", "1" * 20)
    found["crowded"] = outcome("crowded", "2" * 20)
    found["crowded-in-place"] = len(list(crowded.glob("*.lock")))
    tight = build / "lane-tight"
    tight.mkdir()
    for index in range(free() - 1):
        (tight / f"run-{index:04}.lock").write_text("", encoding="utf-8")
    found["tight-locks"] = len(list(tight.glob("*.lock")))
    found["tight-free"] = free()
    found["tight"] = outcome("tight", "3" * 20)
    found["tight-in-place"] = tight.is_dir()
archive = build / "fanout-retained" / ("1" * 20) / "worker" / "lane" / "opam"
found["archived"] = len(list(archive.iterdir())) if archive.is_dir() else 0
print(json.dumps(found))
"""


def _native_locks_fit_descriptor_limit() -> None:
    """Retirement opens only the locks it selects, never every directory, so a lane
    with more directories than descriptors retires, a held nested lock still refuses
    it, and more lock files than descriptors refuse as a verdict naming the path,
    never as an uncaught OSError. A lane whose root and locks take every free
    descriptor leaves none for the repeated selection's listing, which refuses naming
    the directory and the exhaustion rather than reporting the locks as changed."""
    limit = 64
    with tempfile.TemporaryDirectory(prefix="vos-test-") as work:
        done = subprocess.run([sys.executable, "-c", _DESCRIPTOR_PROBE, work, str(limit)],
                              capture_output=True, encoding="utf-8", errors="replace",
                              check=False, timeout=300, env={**os.environ, "PYTHONPATH": str(TOOLS)})
    ensure(done.returncode == 0, f"the descriptor probe must answer: {done.stderr[-800:]!r}")
    found = json.loads(done.stdout)
    ensure(found["limit"] == limit and found["control"] == f"OSError {errno.EMFILE}",
           f"precondition: holding every directory exhausts the lowered limit, got {found}")
    ensure(str(found["nested"]).startswith("refused: native output lock is active")
           and str(found["nested"]).endswith("/opam/package-0001/lib/cache.lock"),
           f"a producer's nested lock file still refuses retirement, got {found['nested']}")
    ensure(str(found["directory"]).startswith("refused: native output lock is active")
           and str(found["directory"]).endswith("/lane-worker/proof-gate") and found["held-in-place"],
           f"the proof workspace's directory lock still refuses retirement, got {found['directory']}")
    ensure(found["retired"] == "retired" and found["archived"] == 4 * limit,
           f"a lane with more directories than descriptors retires whole, got {found}")
    ensure(str(found["crowded"]).startswith("refused: native output lock cannot be taken: ")
           and "run-" in str(found["crowded"]) and f"{2 * limit + 1} locks needed" in str(found["crowded"])
           and found["crowded-in-place"] == 2 * limit,
           f"more lock files than descriptors refuse naming the path and move nothing, got {found}")
    ensure(found["tight-free"] == found["tight-locks"] + 1,
           f"precondition: the tight lane's root and locks take every free descriptor, got {found}")
    ensure(str(found["tight"]).startswith("refused: directory cannot be listed: ")
           and str(found["tight"]).endswith(f"/lane-tight ({os.strerror(errno.EMFILE)})")
           and found["tight-in-place"],
           f"exhausted descriptors refuse the repeated selection naming the cause, got {found}")


def _tool_sources(pattern: str) -> list[Path]:
    """The tools' own sources: the tests and any installed environment are not producers."""
    return [path for path in TOOLS.rglob(pattern)
            if not {"tests", "site-packages", "node_modules"} & set(path.relative_to(TOOLS).parts)
            and not any(part.startswith(".") for part in path.relative_to(TOOLS).parts)]


def _checkout_sources(suffixes: tuple[str, ...]) -> list[Path]:
    """This checkout's own sources by suffix: pinned upstreams, peer worktrees, outputs
    and dot-directories hold none of its producers."""
    found: list[Path] = []
    for directory, dirs, files in os.walk(TOOLS.parent):
        dirs[:] = [name for name in dirs if not name.startswith(".")
                   and name not in {"upstream", "out", "node_modules", "site-packages", "__pycache__"}]
        found.extend(Path(directory) / name for name in files if name.endswith(suffixes))
    return found


_FLOCK = re.compile(r"\bflock\b")
_PYTHON_LOCKS = {"fcntl": "flock", "filelock": "lock_descriptor"}


# POSIX record locks: `lockf` and `fcntl`'s `F_SETLK` family, with the large-file
# spellings glibc declares, `lockf64`, `F_SETLK64` and `F_SETLKW64`, the last two of
# which Python's `fcntl` also exports; `F_OFD_SETLK` and `F_OFD_SETLKW` have none. A
# record lock and a `flock` on one file neither exclude each other nor are taken by
# the retirement.
_RECORD_LOCKS = frozenset({"lockf", "lockf64", "F_SETLK", "F_SETLKW", "F_SETLK64", "F_SETLKW64",
                           "F_OFD_SETLK", "F_OFD_SETLKW"})
_RECORD_LOCK = re.compile(r"\b(?:lockf(?:64)?|F_(?:OFD_)?SETLKW?(?:64)?)\b")


class _PythonLocks:
    """Collect lock sites in one breadth-first traversal of each Python source.

    The traversal carries the innermost function and preserves ast.walk order for
    diagnostics. Imported lock names bind across the whole source, even if the
    import follows a use. Docstrings can name launch flags but are not lock sites.
    """

    def __init__(self) -> None:
        self.sites: set[tuple[str, str]] = set()
        self.records: list[str] = []
        self.launchers: set[str] = set()
        self.callers = 0
        self.invalid_caller = ""

    def scan(self, name: str, tree: ast.Module) -> None:
        filename = name.rsplit("/", 1)[-1]
        bound: set[str] = set()
        uses: set[tuple[str, str]] = set()
        docstrings: set[ast.Constant] = set()
        pending: deque[tuple[ast.AST, str]] = deque([(tree, "<module>")])
        while pending:
            node, owner = pending.popleft()
            if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                owner = node.name
            pending.extend((child, owner) for child in ast.iter_child_nodes(node))
            if isinstance(node, ast.Module | ast.ClassDef | ast.FunctionDef | ast.AsyncFunctionDef):
                first = node.body[0] if node.body else None
                if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
                        and isinstance(first.value.value, str)):
                    docstrings.add(first.value)
            elif isinstance(node, ast.ImportFrom) and node.module is not None and node.module in _PYTHON_LOCKS:
                lock = _PYTHON_LOCKS[node.module]
                bound.update(alias.asname or lock for alias in node.names if alias.name in {lock, "*"})
            elif isinstance(node, ast.Call):
                self._caller(filename, node)
            elif isinstance(node, ast.Attribute):
                if node.attr in _PYTHON_LOCKS.values():
                    self.sites.add((name, owner))
                if node.attr in _RECORD_LOCKS:
                    self._record(name, node.lineno)
            elif isinstance(node, ast.Name):
                uses.add((node.id, owner))
                if node.id in _RECORD_LOCKS:
                    self._record(name, node.lineno)
            elif isinstance(node, ast.alias):
                if node.name in _RECORD_LOCKS:
                    self._record(name, node.lineno)
            elif isinstance(node, ast.Constant):
                if isinstance(node.value, str) and node.value.startswith("--blkdev-image"):
                    self.launchers.add(name)
                if node in docstrings:
                    continue
                value = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
                if not isinstance(value, str):
                    continue
                if _FLOCK.search(value) or re.search(r"\block_descriptor\b", value):
                    self.sites.add((name, owner))
                if _RECORD_LOCK.search(value):
                    self._record(name, node.lineno)
        self.sites.update((name, owner) for symbol, owner in uses if symbol in bound)

    def _record(self, name: str, line: int) -> None:
        self.records.append(f"{name}:{line}: a POSIX record lock")

    def _caller(self, filename: str, call: ast.Call) -> None:
        if not ((isinstance(call.func, ast.Attribute) and call.func.attr == "_hold")
                or (filename == "proofs.py" and isinstance(call.func, ast.Name) and call.func.id == "_hold")):
            return
        self.callers += 1
        arg = call.args[0] if call.args else None
        if not self.invalid_caller and not (isinstance(arg, ast.Call) and (
                (isinstance(arg.func, ast.Name) and arg.func.id == "workspace")
                or (isinstance(arg.func, ast.Attribute) and arg.func.attr == "workspace"))):
            self.invalid_caller = f"{filename}:{call.lineno} flocks a directory other than the proof workspace"


# The one recognized shell form: `flock` with option flags and a numeric descriptor,
# ending its command.
_SHELL_FLOCK = re.compile(r"flock(?:[ \t]+(?:-[A-Za-z]+|--[a-z][a-z-]*))+[ \t]+(\d+)[ \t]*(?:$|[;&|)])",
                          re.MULTILINE)


def _shell_code(text: str) -> str:
    """A script with each comment blanked: a `#` opening a word outside quotes runs to
    the end of its line."""
    kept: list[str] = []
    quote, comment, escaped = "", False, False
    for index, char in enumerate(text):
        if comment:
            comment = char != "\n"
            kept.append(char if char == "\n" else " ")
            continue
        if escaped:
            escaped = False
        elif char == "\\" and quote != "'":
            escaped = True
        elif quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        elif char == "#" and (index == 0 or text[index - 1] in " \t\n;&|()"):
            comment = True
            kept.append(" ")
            continue
        kept.append(char)
    return "".join(kept)


# The redirects of a descriptor the scan reads, each with its operator, here-document,
# clobbering and duplicating ones among them, and its whole target word, quoted parts
# and the bare text joined to them; `_SHELL_DESCRIPTOR` counts every redirect of the
# descriptor, among them one whose word this cannot match, such as a process
# substitution's `9< <(cmd)`.
_SHELL_REDIRECT = r"(?<![\w&$]){fd}(<<<|<<-|<<|>>|>\||<>|>&|<&|>|<)[ \t]*((?:\"[^\"]*\"|'[^']*'|[^\s;&|)<>\"'])+)"
_SHELL_DESCRIPTOR = r"(?<![\w&$]){fd}[<>]"


def _shell_flock_sites(text: str) -> tuple[set[str], list[str]]:
    """The descriptors a script flocks in the recognized form, each opened only by `>`,
    `>>`, `<` or `<>` on a word that is one double-quoted `*.lock` path, and, unclassified,
    every other `flock` outside comments, among them one whose descriptor has a redirect
    the scan cannot read."""
    code = _shell_code(text)
    descriptors: set[str] = set()
    unclassified: list[str] = []
    for token in _FLOCK.finditer(code):
        line = code.count("\n", 0, token.start()) + 1
        form = _SHELL_FLOCK.match(code, token.start())
        if form is None:
            unclassified.append(f"line {line}: flock outside the recognized form")
            continue
        fd = form.group(1)
        redirects = [(found.group(1), found.group(2))
                     for found in re.finditer(_SHELL_REDIRECT.format(fd=fd), code)]
        if len(re.findall(_SHELL_DESCRIPTOR.format(fd=fd), code)) != len(redirects):
            unclassified.append(f"line {line}: descriptor {fd} has a redirect the scan cannot read")
            continue
        other = sorted({operator for operator, _ in redirects} - {">", ">>", "<", "<>"})
        if other:
            unclassified.append(f"line {line}: descriptor {fd} is redirected by {', '.join(other)}")
            continue
        if not redirects or not all(re.fullmatch(r'"[^"]*\.lock"', word) for _, word in redirects):
            unclassified.append(f"line {line}: descriptor {fd} is not redirected only to one quoted *.lock path")
            continue
        descriptors.add(fd)
    return descriptors, unclassified


def _c_code(text: str) -> str:
    """A C or C++ source with its comments blanked and its literals kept."""
    kept: list[str] = []
    state, index = "", 0
    while index < len(text):
        char, pair = text[index], text[index:index + 2]
        if state == "line":
            state = "" if char == "\n" else state
            kept.append(char if char == "\n" else " ")
            index += 1
        elif state == "block":
            state, step = ("", 2) if pair == "*/" else (state, 1)
            kept.append("\n" if char == "\n" else " ")
            index += step
        elif state:
            step = 2 if char == "\\" else 1
            kept.append(text[index:index + step])
            state = "" if char == state else state
            index += step
        elif pair in {"//", "/*"}:
            state = "line" if pair == "//" else "block"
            kept.append("  ")
            index += 2
        else:
            state = char if char in "'\"" else ""
            kept.append(char)
            index += 1
    return "".join(kept)


def _c_flock_calls(text: str) -> int | None:
    """How many `flock(` calls one C or C++ source makes, or `None` when `flock` also
    occurs outside comments as anything but a call."""
    code = _c_code(text)
    calls = len(re.findall(r"\bflock\s*\(", code))
    return calls if calls == len(_FLOCK.findall(code)) else None


# What a `flock(` count cannot read: a POSIX record lock, in its large-file spelling
# too, and the `flock` system call reached by its number, which `\bflock\b` does not
# match.
_C_UNREAD_LOCK = re.compile(r"\blockf(?:64)?\b|\bF_(?:OFD_)?SETLKW?(?:64)?\b|\b(?:SYS|__NR)_flock\b")


def _c_unread_locks(text: str) -> int:
    """How many record locks and numbered `flock` system calls one C or C++ source
    names outside comments."""
    return len(_C_UNREAD_LOCK.findall(_c_code(text)))


def _campaign_lock(tree: ast.Module) -> str | None:
    """The target, as source, of the `hold_lock` that a module's `run` holds across its
    whole body, or `None` unless every statement after its docstring sits inside one
    `with` whose first item is `hold_lock(<target>, ...)`, and every `--blkdev-image*`
    string the module spells sits in that `with`'s body: a `with` enters its items left
    to right, so an item before the lock runs unheld, and a block image passed from
    anywhere else can be launched without the lock."""
    run = next((node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == "run"), None)
    if run is None:
        return None
    body, first = run.body, run.body[0] if run.body else None
    if (isinstance(first, ast.Expr) and isinstance(first.value, ast.Constant)
            and isinstance(first.value.value, str)):
        body = body[1:]
    block = body[0] if len(body) == 1 else None
    if not isinstance(block, ast.With):
        return None
    held = block.items[0].context_expr
    if not (isinstance(held, ast.Call) and isinstance(held.func, ast.Attribute)
            and held.func.attr == "hold_lock" and held.args):
        return None
    inside = {id(node) for statement in block.body for node in ast.walk(statement)}
    if any(isinstance(node, ast.Constant) and isinstance(node.value, str)
           and node.value.startswith("--blkdev-image") and id(node) not in inside
           for node in ast.walk(tree)):
        return None
    return ast.unparse(held.args[0])


def _producer_lock_scanners_fail_closed() -> None:
    """A Python `flock` bound by import or named by any string but a docstring is a
    site, a shell or C `flock` outside the one recognized form is reported rather than
    passed over, and so is a POSIX record lock, in its large-file spelling too, or a
    numbered `flock` system call."""
    def probe(text: str) -> _PythonLocks:
        locks = _PythonLocks()
        locks.scan("probe.py", ast.parse(text))
        return locks

    mixed = probe('"""--blkdev-image-create"""\n'
                  'def take():\n    alias = grab\n    fcntl.lockf(fd)\n'
                  'from fcntl import flock as grab\n'
                  'cmd = b"\\x66lock"\nimage = "--blkdev-\\x69mage"\n'
                  'other = b"\\x6cockf"\nproofs._hold(wrong())\nproofs._hold(workspace())\n')
    ensure(mixed.sites == {("probe.py", "take"), ("probe.py", "<module>")}
           and mixed.records == [f"probe.py:{line}: a POSIX record lock" for line in (8, 4)]
           and mixed.launchers == {"probe.py"} and mixed.callers == 2
           and mixed.invalid_caller.startswith("probe.py:9 "),
           "late imports, escaped strings, record order and workspace calls must survive one traversal")
    ensure(probe('"""--blkdev-image-create"""').launchers == {"probe.py"}
           and probe('flag = "--blkdev-\\x69mage"').launchers == {"probe.py"},
           "both docstrings and escaped launchers must be classified")

    for text, owner in (("from fcntl import flock as grab\ndef take(fd):\n    grab(fd, 2)\n", "take"),
                        ("from filelock import lock_descriptor as grab\ndef take(fd):\n    grab(fd)\n", "take"),
                        ("import filelock\ndef take(fd):\n    filelock.lock_descriptor(fd)\n", "take"),
                        ("from fcntl import *\ndef take(fd):\n    flock(fd, 2)\n", "take"),
                        ("import subprocess\ndef run(path):\n"
                         "    subprocess.run(['flock', '-x', path, 'true'])\n", "run"),
                        ("import subprocess\ndef run():\n"
                         "    subprocess.run('flock -x 9 true', shell=True)\n", "run"),
                        ("import subprocess\ndef run(path):\n"
                         "    command = ['flock', '-x', path, 'true']\n    subprocess.run(command)\n", "run"),
                        ("import subprocess\nLOCK = ('flock', '-x')\ndef run(path):\n"
                         "    subprocess.run([*LOCK, path, 'true'])\n", "<module>"),
                        ("import fcntl\ndef take(fd):\n    vars(fcntl)['flock'](fd, 2)\n", "take"),
                        ('X = 1\n"""flock, after a statement, is no docstring."""\n', "<module>"),
                        ("import fcntl\ntake = fcntl.flock\n", "<module>")):
        found = probe(text).sites
        ensure(found == {("probe.py", owner)}, f"the Python scan must find {text!r}, got {found}")
    ensure(probe('"""flock is described, not called."""\n'
                 'class C:\n    """Nor is flock here."""\n'
                 'def f():\n    """Nor here: flock."""\n').sites == set(),
           "a docstring naming flock is not a site")
    for text in ('flock -x "$dir/work.lock" true\n',
                 '(\n    flock --exclusive 9\n) 9>"$dir/state.json"\n',
                 '(\n    flock 9\n) 9>"$dir/work.lock"\n',
                 '(\n    flock -w 10 9\n) 9>"$dir/work.lock"\n',
                 '(\n    flock -x 9\n) 9>"$dir.lock"/state.json\n',
                 '(\n    flock -x 9\n) 9>"$d/work.lock"\n: 9>|"$d/state.json"\n',
                 '(\n    flock -x 9\n) 9>"$d/work.lock" 9>&3\n',
                 '(\n    flock -x 9\n) 9>"$d/work.lock" 9<<END\nEND\n',
                 '(\n    flock -x 9\n) 9>"$d/work.lock" 9< <(cat "$d/state.json")\n',
                 'command -v flock >/dev/null\n'):
        descriptors, unclassified = _shell_flock_sites(text)
        ensure(len(unclassified) == 1 and not descriptors,
               f"the shell scan must report {text!r}, got {descriptors}, {unclassified}")
    ensure(_shell_flock_sites('# flock -x 9 is how\n(\n    flock -x 9\n) 9>"$d/.x.lock"\n') == ({"9"}, []),
           "the recognized form classifies, and a comment is not an occurrence")
    ensure(_c_flock_calls("/* flock(fd) */ int f(int fd) { return flock(fd, 2); } // flock(fd)\n") == 1,
           "the C scan counts a call and skips comments")
    ensure(_c_flock_calls('auto take = flock; const char *s = "flock";\n') is None,
           "the C scan reports a flock it cannot read as a call")
    for text, line in (("import fcntl\ndef take(fd):\n    fcntl.lockf(fd, fcntl.LOCK_EX)\n", 3),
                       ("import os\ndef take(fd):\n    os.lockf(fd, os.F_LOCK, 0)\n", 3),
                       ("import fcntl\ndef take(fd, record):\n    fcntl.fcntl(fd, fcntl.F_SETLK, record)\n", 3),
                       ("import fcntl\ndef take(fd, record):\n    fcntl.fcntl(fd, fcntl.F_SETLKW, record)\n", 3),
                       ("from fcntl import F_OFD_SETLK as SET, fcntl\ndef take(fd, record):\n"
                        "    fcntl(fd, SET, record)\n", 1),
                       ("from fcntl import *\ndef take(fd, record):\n    fcntl(fd, F_OFD_SETLKW, record)\n", 3),
                       ("import fcntl\ndef take(fd, record):\n    fcntl.fcntl(fd, fcntl.F_SETLK64, record)\n", 3),
                       ("from fcntl import F_SETLKW64 as WAIT, fcntl\ndef take(fd, record):\n"
                        "    fcntl(fd, WAIT, record)\n", 1),
                       ("from posix import lockf as grab\ndef take(fd):\n    grab(fd, 1, 0)\n", 1),
                       ("import ctypes\ndef take(fd):\n    getattr(ctypes.CDLL(None), 'lockf')(fd, 1, 0)\n", 3),
                       ("import ctypes\ndef take(fd):\n    ctypes.CDLL(None).lockf64(fd, 1, 0)\n", 3)):
        found = probe(text).records
        ensure(found == [f"probe.py:{line}: a POSIX record lock"],
               f"the Python scan must report the record lock in {text!r} at line {line}, got {found}")
    ensure(probe('"""lockf and F_SETLK are described."""\n'
                 "import fcntl\ndef take(fd):\n    fcntl.flock(fd, 2)\n").records == [],
           "a docstring naming a record lock, and a flock, are no record locks")
    for text, count in (("int f(int fd) { return lockf(fd, F_LOCK, 0); }\n", 1),
                        ("int f(int fd) { return lockf64(fd, F_LOCK, 0); }\n", 1),
                        ("fcntl(fd, F_SETLK, &l); fcntl(fd, F_SETLKW, &l);\n", 2),
                        ("struct flock64 l; fcntl(fd, F_SETLK64, &l); fcntl(fd, F_SETLKW64, &l);\n", 2),
                        ("fcntl(fd, F_OFD_SETLK, &l); fcntl(fd, F_OFD_SETLKW, &l);\n", 2),
                        ("syscall(SYS_flock, fd, 2); syscall(__NR_flock, fd, 8);\n", 2),
                        ("/* lockf(fd), F_SETLK */ int fd; // syscall(SYS_flock, fd, 2)\n", 0)):
        ensure(_c_unread_locks(text) == count, f"the C scan must count {count} in {text!r}")
    def campaign(text: str) -> str | None:
        return _campaign_lock(ast.parse(text))

    ensure(campaign('def run(root, output):\n    """Held throughout."""\n'
                    '    with env.hold_lock(output.parent / "persistence", "x"):\n'
                    '        launch(output)\n') == "output.parent / 'persistence'",
           "a run whose whole body sits inside its lock names the lock's target")
    ensure(campaign('def run(root, output):\n    with env.hold_lock(output, "x"), open(output) as stream:\n'
                    '        launch(stream)\n') == "output",
           "an item after the lock enters with it held")
    ensure(campaign('def run(root, output):\n    with env.hold_lock(output, "x"):\n'
                    '        def execute(image):\n            emulate(["--blkdev-image", image])\n'
                    '        execute(output)\n') == "output",
           "a block image passed from inside the lock is held")
    for text in ('def run(root, output):\n    launch(output)\n'
                 '    with env.hold_lock(output, "x"):\n        launch(output)\n',
                 'def run(root, output):\n    with open(output) as stream:\n        launch(stream)\n',
                 'def run(root, output):\n    with launch(output), env.hold_lock(output, "x"):\n        launch(output)\n',
                 'def other(root, output):\n    with env.hold_lock(output, "x"):\n        launch(output)\n',
                 'def launch(output):\n    emulate(["--blkdev-image-create", output])\n'
                 'def run(root, output):\n    with env.hold_lock(output, "x"):\n        launch(output)\n',
                 'IMAGE = "--blkdev-image"\ndef run(root, output):\n'
                 '    with env.hold_lock(output, "x"):\n        emulate([IMAGE, output])\n'):
        ensure(campaign(text) is None,
               f"a run not wholly inside a lock, or a block image outside it, holds none: {text!r}")


def _producer_lock_inventory() -> None:
    """Retirement's lock selection covers a producer only while its lock is a `*.lock`
    file, a directory in `_DIRECTORY_LOCKS`, or a lock of its own inside an output
    beside which its launcher holds a `*.lock`: each `flock` site in the tools' Python
    and in the checkout's shell and C and C++ sources is classified here, and an
    occurrence the scans cannot classify fails, as does any POSIX record lock, which a
    `flock` neither excludes nor is excluded by."""
    lock_files = {("vos/env.py", "_flock"), ("vos/env.py", "_unlock"),  # env._lock_path
                  ("gitfanout/manager.py", "_exclusive"),  # out/fanout/.lock, host side
                  ("vos/openssl.py", "install"),  # <private prefix>/.install.lock
                  ("gitfanout/native.py", "move_locked")}  # the retirement itself
    directories = {("vos/cli/proofs.py", "_hold")}
    locks = _PythonLocks()
    campaign: ast.Module | None = None
    modules = {path.relative_to(TOOLS).as_posix(): path for path in _tool_sources("*.py")}
    modules.update(gitfanout_sources())
    for name, path in modules.items():
        tree = ast.parse(path.read_text(encoding="utf-8"))
        locks.scan(name, tree)
        if name == "vos/block_persistence.py":
            campaign = tree
    sites = locks.sites
    ensure(directories | {("vos/env.py", "_flock"), ("gitfanout/manager.py", "_exclusive")} <= sites,
           f"precondition: the scan finds the known flock sites, got {sites}")
    ensure(sites <= lock_files | directories, f"unclassified flock sites: {sites - lock_files - directories}")
    ensure(not locks.records, f"unclassified POSIX record locks: {locks.records}")
    # Native producers' own locks, by file. The emulator flocks a `--blkdev-image`,
    # which the tools pass only from `block_persistence.run`, under the
    # `persistence.lock` that `run` holds in its output's directory across its whole
    # body; the unit test and the emulator it launches lock images in its scratch in
    # the build tree, under the lock ctest's caller holds beside that tree.
    native = {"model/c_emulator/blkdev_image.cpp": 1, "model/test/unit_tests/block_image.cpp": 1}
    counts: dict[str, int | None] = {}
    unread: dict[str, int] = {}
    for path in _checkout_sources((".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp")):
        text = path.read_text(encoding="utf-8", errors="replace")
        if _FLOCK.search(text) is not None:
            counts[path.relative_to(TOOLS.parent).as_posix()] = _c_flock_calls(text)
        if _C_UNREAD_LOCK.search(text) is not None:
            unread[path.relative_to(TOOLS.parent).as_posix()] = _c_unread_locks(text)
    ensure({name: count for name, count in counts.items() if count != 0} == native,
           f"unclassified native flock sites (file: calls, None where one is not a call): {counts}")
    ensure(not any(unread.values()),
           f"unclassified native record locks and numbered flock system calls (file: count): {unread}")
    ensure(locks.launchers == {"vos/block_persistence.py"},
           f"only the persistence campaign passes the emulator a block image, got {locks.launchers}")
    held = _campaign_lock(campaign) if campaign is not None else None
    ensure(held == "output.parent / 'persistence'",
           "block_persistence.run must hold its output directory's persistence.lock across its whole body, "
           f"and spell every block image inside it, got {held}")
    ensure(not locks.invalid_caller, locks.invalid_caller)
    ensure(locks.callers > 0, "precondition: the proof workspace's lock callers are found")
    lane = Path("/nonexistent/build/lane-worker").resolve()
    with patch.object(proofs_cli.proofenv, "lane_of", return_value="worker"), \
            patch.object(proofs_cli.proofenv, "lane_root", return_value=lane), \
            patch.object(proofs_cli.proofenv, "filesystem", return_value="ext4"):
        held = proofs_cli.workspace(Path("/nonexistent/checkout").resolve())
    ensure(held.parent == lane and held.name in outputs._DIRECTORY_LOCKS,
           f"the proof workspace {held} must be a directory lock retirement holds")
    installers = 0
    for script in _checkout_sources((".sh",)):
        descriptors, unclassified = _shell_flock_sites(script.read_text(encoding="utf-8"))
        installers += bool(descriptors)
        ensure(not unclassified, f"{script.name}: {unclassified}")
    ensure(installers > 0, "precondition: the toolchain installer scripts' locks are found")


def cases() -> list[Case]:
    return [Case("retains-outputs-and-repeats", _retains_outputs_and_repeats),
            Case("nested-ignored-directory", _nested_ignored_directory),
            Case("dirty-and-unintegrated", _dirty_and_unintegrated),
            Case("changed-identity-and-locked", _changed_identity_and_locked),
            Case("host-owned-and-outside", _host_owned_and_outside),
            Case("nested-repository", _nested_repository),
            Case("output-gone-before-resume", _output_gone_before_resume),
            Case("native-receipt-survives-resume", _native_receipt_survives_resume),
            Case("interrupted-after-git-remove", _interrupted_after_git_remove),
            Case("branch-moved-after-removal", _branch_moved_after_removal),
            Case("missing-without-receipt", _missing_without_receipt),
            Case("records", _records), Case("log-inventory-covers-callers", _log_inventory_covers_callers),
            Case("producer-lock-inventory", _producer_lock_inventory),
            Case("producer-lock-scanners-fail-closed", _producer_lock_scanners_fail_closed),
            Case("symlink-escape", _symlink_escape, lane="guest"),
            Case("native-outputs-and-lock", _native_outputs_and_lock, lane="guest"),
            Case("native-directory-lock", _native_directory_lock, lane="guest"),
            Case("native-linked-proof-workspace", _native_linked_proof_workspace, lane="guest"),
            Case("native-locks-taken-late", _native_locks_taken_late, lane="guest"),
            Case("native-hard-linked-locks", _native_hard_linked_locks, lane="guest"),
            Case("native-lock-replaced-late", _native_lock_replaced_late, lane="guest"),
            Case("native-unlistable-directory", _native_unlistable_directory, lane="guest"),
            Case("venv-links-and-target-locks", _venv_links_and_target_locks, lane="guest"),
            Case("native-exact-log-ownership", _native_exact_log_ownership, lane="guest"),
            Case("native-log-directories-and-companions", _native_log_directories_and_companions, lane="guest"),
            Case("native-log-locks-and-peer-directories", _native_log_locks_and_peer_directories, lane="guest"),
            Case("native-oracle-locks-of-every-edition", _native_oracle_locks_of_every_edition, lane="guest"),
            Case("persistence-campaign-lock", _persistence_campaign_lock, lane="guest"),
            Case("idealloc-build-lock", _idealloc_build_lock, lane="guest"),
            Case("native-locks-fit-descriptor-limit", _native_locks_fit_descriptor_limit, lane="guest")]
