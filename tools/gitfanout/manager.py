# SPDX-License-Identifier: Apache-2.0
# Adapted from the FreeHold and HoldFast fan-out commands.
"""Merge frozen worker commits and retire their checkouts after local validation."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections.abc import Callable, Generator
from contextlib import contextmanager, nullcontext
from pathlib import Path
from typing import NotRequired, TypedDict, cast

from . import retire, worktree
from .atomic import read_json, write_json

_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")
_STATUSES = frozenset({"initialized", "integrating", "integrated", "retiring", "complete"})


class FanoutError(ValueError):
    """A batch cannot continue safely."""


class Batch(TypedDict):
    version: int
    batch: str
    root: str
    base: str
    branch: str
    policy: NotRequired[str]
    deferred: list[str]
    lanes: list[dict[str, object]]
    retired: dict[str, object]
    status: str
    revision: NotRequired[str]
    validated_revision: NotRequired[str]
    changed_paths: NotRequired[list[str]]


def _git(root: Path, *args: str) -> str:
    return worktree._git(root, *args).decode("utf-8").strip()


def _dirty_git_op(root: Path) -> str | None:
    admin = Path(_git(root, "rev-parse", "--absolute-git-dir"))
    for name in ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply", "sequencer"):
        if (admin / name).exists():
            return name
    return None


def _no_git_op(root: Path) -> None:
    if (name := _dirty_git_op(root)) is not None:
        raise ValueError(f"finish or abort the existing Git operation first: {name}")


def _is_clean(root: Path) -> bool:
    return not _git(root, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none") and _dirty_git_op(root) is None


def _clean(root: Path) -> None:
    status = _git(root, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=none")
    if status:
        raise ValueError(f"checkout has uncommitted inputs: {root}\n{status}")
    _no_git_op(root)


def _location(root: Path, name: str) -> Path:
    if not worktree.portable_name(name):
        raise ValueError("batch must be a portable lowercase lane-style name")
    target = root / "out" / "fanout" / name
    for part in (root / "out", root / "out" / "fanout", target):
        if part.is_symlink() or part.is_junction() or part.resolve() != part:
            raise ValueError(f"batch directory must not redirect: {part}")
    if not worktree._git(root, "check-ignore", "--no-index", "--", "out/fanout/", allowed=(0, 1)):
        raise ValueError("out/fanout must be ignored before recording a batch")
    if worktree._git(root, "ls-files", "-z", "--", "out/fanout/"):
        raise ValueError("batch storage contains tracked files")
    return target


@contextmanager
def _exclusive(root: Path) -> Generator[None]:
    """All batches in one integration checkout share a process-lifetime lock."""
    directory = _location(root, "lock").parent
    directory.mkdir(parents=True, exist_ok=True)
    lock = directory / ".lock"
    if lock.is_symlink() or lock.is_junction() or lock.resolve() != lock:
        raise ValueError(f"integration lock must not redirect: {lock}")
    with lock.open("a+b") as stream:
        if stream.tell() == 0:
            stream.write(b"0")
            stream.flush()
        stream.seek(0)
        if sys.platform == "win32":
            import msvcrt

            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            except OSError as err:
                raise ValueError("another fanout command owns this integration checkout") from err
        else:
            import fcntl

            try:
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as err:
                raise ValueError("another fanout command owns this integration checkout") from err
        try:
            yield
        finally:
            if sys.platform == "win32":
                stream.seek(0)
                msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(stream.fileno(), fcntl.LOCK_UN)


def _save(path: Path, state: Batch) -> None:
    write_json(path, state)


def _checkout(root: Path, state: Batch) -> None:
    if state["branch"] != "main":
        raise ValueError("completion requires main; initialize a new batch on main")
    top = _git(root, "rev-parse", "--show-toplevel")
    if top != root.as_posix() and Path(top).resolve() != root:
        raise ValueError("integration root is no longer a checkout")
    if _git(root, "symbolic-ref", "HEAD") != "refs/heads/main":
        raise ValueError("integration branch changed since batch initialization")
    _git(root, "merge-base", "--is-ancestor", state["base"], "HEAD")


def _merge_message(root: Path, lane: retire.LaneRecord) -> str:
    name = lane.branch or lane.lane
    latest = _git(root, "log", "-1", "--no-merges", "--format=%s", f"HEAD..{lane.head}")
    return f"Merge {name}: {latest}" if latest else f"Merge {name}"


def _changed_paths(root: Path, base: str, revision: str) -> list[str]:
    if base == revision:
        return []
    raw = worktree._git(root, "diff", "--name-only", "-z", "--no-renames", base, revision, "--")
    paths = sorted(set(raw.decode("utf-8").removesuffix("\0").split("\0")))
    return [] if paths == [""] else paths


def _settled(root: Path, state: Batch, revision: str) -> None:
    _checkout(root, state)
    _clean(root)
    if _git(root, "rev-parse", "HEAD") != revision:
        raise ValueError("integration revision changed during local validation or retirement")


def _digest(target: Path) -> str:
    with target.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


class Manager[B: Batch]:
    """Override policy hooks for a project while sharing the journal and Git lifecycle."""

    policy = "gitfanout"
    legacy_statuses: frozenset[str] = frozenset[str]()
    completion = "Local batch complete."

    def add_options(self, parser: argparse.ArgumentParser) -> None:
        """Extend the init and complete parsers."""

    def options(self, root: Path, args: argparse.Namespace, /) -> dict[str, object]:
        """Return the project fields to persist at initialization."""
        del root, args
        return {}

    def validate_options(self, state: B) -> None:
        """Validate project fields before the first save and on each reload."""

    def repair(self, root: Path) -> None:
        """Repair derived inputs before the explicit commit, if any."""

    def validate(self, root: Path, state: B) -> None:
        """Raise on a failed check. The caller verifies the exact commit after return."""

    def completed_revision(self, state: B) -> str | None:
        return state.get("revision")

    def _load(self, path: Path, root: Path) -> B:
        value = read_json(path)
        if type(value.get("version")) is not int or value["version"] != 1:
            raise ValueError("unsupported fanout journal")
        if value.get("root") != str(root) or value.get("batch") != path.parent.name:
            raise ValueError("journal belongs to a different integration checkout or batch")
        if value.get("policy", None if self.policy == "gitfanout" else self.policy) != self.policy:
            raise ValueError("journal belongs to a different validation policy")
        for key in ("base", "branch", "status"):
            if not isinstance(value.get(key), str) or not value[key]:
                raise ValueError(f"invalid batch {key}")
        if value["status"] not in _STATUSES | self.legacy_statuses:
            raise ValueError(f"invalid batch status: {value['status']}")
        for key in ("base", "revision", "validated_revision"):
            token = value.get(key)
            if key in value and (not isinstance(token, str) or not _COMMIT.fullmatch(token)):
                raise ValueError(f"invalid local {key}")
        for key in ("deferred", "changed_paths"):
            items = value.get(key, [] if key == "changed_paths" else None)
            if not isinstance(items, list) or not all(isinstance(item, str) for item in items):
                raise ValueError(f"invalid batch {key} list")
        lanes = value.get("lanes")
        if not isinstance(lanes, list):
            raise FanoutError("invalid batch lanes")
        paths = [retire.validate_record(lane).path for lane in lanes]
        if len(set(paths)) != len(paths) or str(root) in paths:
            raise FanoutError("duplicate or self-referential worker")
        retired = value.get("retired")
        if (not isinstance(retired, dict) or not set(retired).issubset(paths)
                or (retired and value["status"] not in {"retiring", "complete"})):
            raise FanoutError("invalid retirement journal")
        state = cast("B", value)
        self.validate_options(state)
        return state

    def initialize(self, root: Path, args: argparse.Namespace, *, allow_dirty: bool = False) -> B:
        if _git(root, "symbolic-ref", "HEAD") != "refs/heads/main":
            raise ValueError(
                "initialize completion on main; select the worktree as a worker to merge and retire"
            )
        path = _location(root, args.batch) / "state.json"
        if path.exists() or path.is_symlink():
            raise ValueError(f"batch already exists: {path}")
        extras = self.options(root, args)
        _no_git_op(root) if allow_dirty else _clean(root)
        paths = [*args.worktree, *args.host_worktree]
        if len({worker.resolve() for worker in paths}) != len(paths):
            raise ValueError("a worktree may appear only once in a batch")
        for worker in paths:
            if worker.resolve() == root:
                raise ValueError("integration checkout cannot be its own worker")
            _clean(worker)
        records = worktree.registered(root) if paths else []
        lanes = [
            retire.record_dict(retire.snapshot(root, worker, owned=owned, records=records))
            for owned, selected in ((True, args.worktree), (False, args.host_worktree))
            for worker in selected
        ]
        fields: dict[str, object] = {
            **extras,
            "policy": self.policy,
            "version": 1,
            "batch": args.batch,
            "root": str(root),
            "base": _git(root, "rev-parse", "HEAD"),
            "branch": "main",
            "deferred": list(args.defer),
            "lanes": lanes,
            "retired": {},
            "status": "initialized",
        }
        state = cast("B", fields)
        self.validate_options(state)
        _save(path, state)
        return state

    def integrate(self, root: Path, state: B, path: Path) -> None:
        _checkout(root, state)
        if state["status"] in {"retiring", "complete"}:
            raise ValueError("batch already integrated, use finish to resume")
        _no_git_op(root)
        for raw in state["lanes"]:
            lane = retire.validate_record(raw)
            if lane.path in state["retired"]:
                continue
            _clean(Path(lane.path))
            current = retire.snapshot(root, Path(lane.path), owned=lane.owned)
            if current != lane:
                raise ValueError(f"worker handoff changed; create a new batch: {lane.path}")
            # An already integrated lane permits authored integrator edits on resume.
            if _git(root, "merge-base", lane.head, "HEAD") == lane.head:
                continue
            _clean(root)
            _git(root, "merge", "--no-ff", "-m", _merge_message(root, lane), lane.head)
            state["status"] = "integrating"
            _save(path, state)
        state["status"] = "integrated"
        _save(path, state)

    def _prepare(self, root: Path, paths: list[str], message: str | None, *, require_clean: bool = True) -> None:
        """Preview and commit only the requested paths after project repair."""
        if bool(paths) != bool(message):
            raise ValueError("--path and --message must be supplied together")
        normalized: list[str] = []
        _no_git_op(root)
        if paths:
            if _git(root, "diff", "--cached", "--name-only"):
                raise ValueError("index already contains staged changes; commit or unstage them first")
            for relative in paths:
                target = root / relative
                if (Path(relative).anchor or ".." in Path(relative).parts or target.resolve() != target
                        or not target.is_relative_to(root)
                        or target.is_dir() or target.is_symlink() or target.is_junction()):
                    raise ValueError(f"--path must name an individual file inside this checkout: {relative}")
                normalized.append(target.relative_to(root).as_posix())
            print(_git(root, "status", "--short", "--untracked-files=all"), flush=True)
            for relative in normalized:
                print(_git(root, "--literal-pathspecs", "diff", "HEAD", "--", relative), flush=True)
                if not _git(root, "--literal-pathspecs", "ls-files", "--", relative):
                    target = root / relative
                    try:
                        preview = target.read_text(encoding="utf-8")
                    except UnicodeDecodeError:
                        print(f"new binary file: {relative} ({target.stat().st_size} bytes; "
                              f"SHA-256 {_digest(target)})", flush=True)
                    else:
                        print(f"new file: {relative}\n{preview}", flush=True)
            _git(root, "--literal-pathspecs", "add", "--", *normalized)
        self.repair(root)
        _no_git_op(root)
        if paths:
            for relative in normalized:
                print(_git(root, "--literal-pathspecs", "diff", "--", relative), flush=True)
            # Already staged deletions are absent from both the index and working tree.
            refresh = [name for name in normalized if (root / name).exists()
                       or _git(root, "--literal-pathspecs", "ls-files", "--", name)]
            if refresh:
                _git(root, "--literal-pathspecs", "add", "--", *refresh)
            if _git(root, "diff", "--cached", "--name-only"):
                staged = set(worktree._git(root, "diff", "--cached", "--name-only", "-z",
                                           "--no-renames").decode().split("\0")) - {""}
                if not staged.issubset(normalized):
                    raise ValueError("unexpected staged changes during repair")
                _git(root, "--literal-pathspecs", "commit", "-m", cast("str", message), "--", *normalized)
        if require_clean:
            try:
                _clean(root)
            except ValueError as err:
                raise ValueError(f"{err}\nInspect diffs and commit explicitly by path before rerunning fanout finish.") from err

    def settle(self, root: Path, state: B, path: Path, args: argparse.Namespace) -> str:
        if path != root / "out" / "fanout" / state["batch"] / "state.json":
            raise FanoutError("unexpected batch path")
        head = _git(root, "rev-parse", "HEAD")
        if (state["status"] == "retiring" and not args.path and not args.message
                and state.get("revision") == state.get("validated_revision") == head):
            _clean(root)
            return head
        self._prepare(root, args.path, args.message)
        revision = _git(root, "rev-parse", "HEAD")
        self.validate(root, state)
        return revision

    def finish(self, root: Path, state: B, path: Path, args: argparse.Namespace) -> bool:
        if state["status"] in {"complete", "retiring"}:
            _checkout(root, state)
        else:
            self.integrate(root, state, path)
        if state["status"] == "complete":
            _clean(root)
            revision = self.completed_revision(state)
            if revision is None or revision != _git(root, "rev-parse", "HEAD"):
                raise ValueError("completed batch inputs changed; initialize a new batch")
            return True
        revision = self.settle(root, state, path, args)
        _settled(root, state, revision)
        state["changed_paths"] = _changed_paths(root, state["base"], revision)
        state["validated_revision"] = revision
        state["revision"] = revision
        state["status"] = "retiring"
        _save(path, state)
        for index, raw in enumerate(state["lanes"]):
            if index > 0:
                _settled(root, state, revision)
            lane = retire.validate_record(raw)
            _git(root, "merge-base", "--is-ancestor", lane.head, revision)
            if lane.path not in state["retired"]:
                state["retired"][lane.path] = retire.retire(
                    root,
                    lane,
                    revision,
                    path.parent / "retained",
                )
                _save(path, state)
        if state["lanes"]:
            _settled(root, state, revision)
        state["status"] = "complete"
        _save(path, state)
        return True

    def complete(self, root: Path, args: argparse.Namespace, path: Path) -> B:
        """Initialize, integrate, repair, run scoped preparation and retire in one command."""
        if bool(args.path) != bool(args.message):
            raise ValueError("--path and --message must be supplied together")
        if args.path and (args.worktree or args.host_worktree):
            raise ValueError("--path and --message cannot be combined with worker lanes in complete; "
                             "merge clean lanes first, then resume with fanout finish --path ... --message ...")
        state = self.initialize(root, args, allow_dirty=bool(args.path))
        self.finish(root, state, path, args)
        return state

    def _add_init_args(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--worktree", metavar="PATH", action="append", type=Path, default=[],
                            help="batch-owned worktree to integrate and retire (repeatable)")
        parser.add_argument("--host-worktree", metavar="PATH", action="append", type=Path, default=[],
                            help="host-owned worktree to integrate and retain (repeatable)")
        self.add_options(parser)
        parser.add_argument("--defer", metavar="CHECK", action="append", default=[],
                            help="record a deferred acceptance check")

    def main(self, argv: list[str] | None = None, *, find_root: Callable[[], Path],
             prog: str = "gitfanout", resume: str = "-m gitfanout") -> int:
        parser = argparse.ArgumentParser(suggest_on_error=True, prog=prog, description=__doc__)
        subs = parser.add_subparsers(dest="command", required=True)
        init = subs.add_parser("init", suggest_on_error=True, help="record completed worker handoffs and batch ownership")
        self._add_init_args(init)
        joining = subs.add_parser("integrate", suggest_on_error=True, help="merge recorded worker commits, stopping on conflicts")
        finishing = subs.add_parser("finish", suggest_on_error=True, help="repair, validate and retire")
        completing = subs.add_parser("complete", suggest_on_error=True,
                                     help="init, integrate and finish a batch in one command")
        self._add_init_args(completing)
        for sub in (finishing, completing):
            sub.add_argument("--path", metavar="FILE", action="append", default=[],
                             help="individual file to stage and commit")
            sub.add_argument("--message", metavar="TEXT",
                             help="commit message for explicitly selected --path files")
        status = subs.add_parser("status", suggest_on_error=True, help="read only the local journal")
        for sub in (init, joining, finishing, completing, status):
            sub.add_argument("batch", help="name of the local integration batch")
        args = parser.parse_args(argv)
        path: Path | None = None
        try:
            root = find_root().resolve()
            path = _location(root, args.batch) / "state.json"
            with nullcontext() if args.command == "status" else _exclusive(root):
                if args.command == "init":
                    state = self.initialize(root, args)
                elif args.command == "complete":
                    state = self.complete(root, args, path)
                    print(self.completion)
                else:
                    state = self._load(path, root)
                    if args.command == "integrate":
                        self.integrate(root, state, path)
                    elif args.command == "finish":
                        self.finish(root, state, path, args)
                        print(self.completion)
                print(json.dumps(state, indent=2))
                print(f"Journal: {path}")
        except (OSError, ValueError, subprocess.SubprocessError) as err:
            print(f"fanout failed: {err}", file=sys.stderr)
            if args.command == "complete" and path is not None and path.exists():
                runner = "python" if sys.platform == "win32" else "python3"
                print(f"Resume after resolving with: {runner} {resume} finish {args.batch}",
                      file=sys.stderr)
            return 1
        return 0
