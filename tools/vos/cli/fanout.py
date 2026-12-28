# SPDX-License-Identifier: Apache-2.0
"""Complete an explicit fan-out batch on local main with safe retirement."""

import argparse
import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Generator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from typing import NotRequired, TypedDict, cast

from filelock import lock_descriptor, unlock_descriptor

from vos import ci_scope, fanout_ci, fanout_retire, receipts
from vos.cli import worktree
from vos.corpus import find_root

# Full lowercase commit SHA accepted by Guest CI's dispatch check.
_COMMIT = re.compile(r"[0-9a-f]{40}")


class FanoutError(ValueError):
    """Batch completion cannot continue without an explicit correction."""


class Batch(TypedDict):
    """Local completion journal (`reading_base` is the ancestor commit for Guest CI proof reading, if any)."""

    version: int
    batch: str
    root: str
    base: str
    branch: str
    remote: str
    cold: bool
    reading_base: NotRequired[str | None]
    full_ci: NotRequired[bool]
    revision: NotRequired[str]
    selection: NotRequired[ci_scope.Selection]
    deferred: list[str]
    lanes: list[dict[str, object]]
    retired: dict[str, object]
    ci: fanout_ci.CIState | None
    status: str


def _git(root: Path, *args: str) -> str:
    return worktree._git(root, *args).decode("utf-8").strip()


def _dirty_git_op(root: Path) -> str | None:
    admin = Path(_git(root, "rev-parse", "--absolute-git-dir"))
    for name in ("MERGE_HEAD", "CHERRY_PICK_HEAD", "REVERT_HEAD", "rebase-merge", "rebase-apply"):
        if (admin / name).exists():
            return name
    return None


def _no_git_op(root: Path) -> None:
    if (name := _dirty_git_op(root)) is not None:
        raise ValueError(f"finish or abort the existing Git operation first: {name}")


def _is_clean(root: Path) -> bool:
    return not _git(root, "status", "--porcelain", "--untracked-files=all") and _dirty_git_op(root) is None


def _clean(root: Path) -> None:
    status = _git(root, "status", "--porcelain", "--untracked-files=all")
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
        if not lock_descriptor(stream.fileno(), blocking=False):
            raise ValueError("another fanout command owns this integration checkout")
        try:
            yield
        finally:
            unlock_descriptor(stream.fileno())


def _save(path: Path, state: Batch) -> None:
    receipts.write(path, state)


def _load(path: Path, root: Path) -> Batch:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict) or value.get("version") != 1:
        raise ValueError("unsupported fanout journal")
    if value.get("root") != str(root) or value.get("batch") != path.parent.name:
        raise ValueError("journal belongs to a different integration checkout or batch")
    for key in ("base", "branch", "remote", "status"):
        if not isinstance(value.get(key), str) or not value[key]:
            raise ValueError(f"invalid batch {key}")
    if "revision" in value and (not isinstance(value["revision"], str)
                                or not _COMMIT.fullmatch(value["revision"])):
        raise ValueError("invalid local settled revision")
    if not isinstance(value.get("cold"), bool):
        raise FanoutError("invalid cold policy")
    if "full_ci" in value and type(value["full_ci"]) is not bool:
        raise FanoutError("invalid full CI policy")
    reading_base = value.get("reading_base")
    if reading_base is not None and (not isinstance(reading_base, str)
                                     or not _COMMIT.fullmatch(reading_base)):
        raise FanoutError("invalid reading base")
    for key in ("deferred", "lanes"):
        if not isinstance(value.get(key), list):
            raise FanoutError(f"invalid batch {key}")
    if not all(isinstance(item, str) for item in value["deferred"]):
        raise ValueError("invalid deferred checks")
    if not isinstance(value.get("retired"), dict):
        raise FanoutError("invalid retirement journal")
    if "ci" not in value:
        raise ValueError("missing CI journal")
    for lane in value["lanes"]:
        fanout_retire.validate_record(lane)
    if value.get("ci") is not None:
        value["ci"] = fanout_ci.validate_state(value["ci"])
        if value["ci"]["cold"] != value["cold"]:
            raise ValueError("CI cold policy differs from the batch")
        if value["ci"].get("reading_base") != reading_base:
            raise ValueError("CI reading base differs from the batch")
        if bool(value["ci"].get("full_ci")) != bool(value.get("full_ci")):
            raise ValueError("full CI policy differs from the batch")
    if "selection" in value:
        raw = value["selection"]
        if not isinstance(raw, dict) or not isinstance(raw.get("revision"), str):
            raise ValueError("invalid frozen CI selection")
        selection = ci_scope.validate_selection(raw, raw["revision"])
        if "revision" in value and value["revision"] != selection["revision"]:
            raise ValueError("CI selection differs from the local settled revision")
        if ((value["cold"] or reading_base is not None or value.get("full_ci"))
                and selection["guest_lanes"] != list(ci_scope.ALL_GUEST_LANES)):
            raise ValueError("cold, full CI and proof reading require every guest lane")
        if (value.get("ci") is not None
                and value["ci"]["revision"] == selection["revision"]
                and "selection" in value["ci"]
                and value["ci"].get("selection") != selection):
            raise ValueError("CI selection differs from the batch")
    elif (value.get("ci") is not None and "selection" in value["ci"]
          and value.get("revision", value["ci"]["revision"]) == value["ci"]["revision"]):
        raise ValueError("CI selection is missing from the batch")
    return cast("Batch", value)


def _reading_base(root: Path, value: str | None) -> str | None:
    """The reading base `init` fixes: a commit main's head descends from, or None.

    Every revision the batch settles descends from main's head at init, so it descends
    from this commit too; `finish` refuses to settle the commit itself.
    """
    if value is None:
        return None
    if not _COMMIT.fullmatch(value):
        raise ValueError("--reading-base must be a full lowercase commit SHA")
    named = worktree._git(root, "rev-parse", "--verify", "--quiet", f"{value}^{{commit}}",
                          allowed=(0, 1)).decode("utf-8").strip()
    if named != value:
        raise ValueError(f"--reading-base names no commit in this checkout: {value}")
    try:
        _git(root, "merge-base", "--is-ancestor", value, "HEAD")
    except worktree.WorktreeError as err:
        raise ValueError(f"--reading-base is not an ancestor of main's head: {value}") from err
    return value


def _reading_settled(root: Path, state: Batch, revision: str) -> None:
    """Refuse a revision Guest CI's dispatch check would refuse beside the reading base."""
    base = state.get("reading_base")
    if base is None:
        return
    if base == revision:
        raise ValueError("the settled revision is the reading base itself; Guest CI reads "
                         "only a proper ancestor, so land a change or initialize a new batch")
    try:
        _git(root, "merge-base", "--is-ancestor", base, revision)
    except worktree.WorktreeError as err:
        raise ValueError(f"the settled revision does not descend from the reading base {base}") from err


def _checkout(root: Path, state: Batch) -> None:
    if state["branch"] != "main":
        raise ValueError("completion requires main; initialize a new batch on main")
    top = _git(root, "rev-parse", "--show-toplevel")
    if top != root.as_posix() and Path(top).resolve() != root:
        raise ValueError("integration root is no longer a checkout")
    if _git(root, "symbolic-ref", "--short", "HEAD") != state["branch"]:
        raise ValueError("integration branch changed since batch initialization")
    _git(root, "merge-base", "--is-ancestor", state["base"], "HEAD")


def initialize(root: Path, args: argparse.Namespace, *, allow_dirty: bool = False) -> Batch:
    if _git(root, "symbolic-ref", "--short", "HEAD") != "main":
        raise ValueError("initialize completion on main; select the worktree as a worker to merge and retire")
    path = _location(root, args.batch) / "state.json"
    if path.exists():
        raise ValueError(f"batch already exists: {path}")
    _no_git_op(root) if allow_dirty else _clean(root)
    paths = [*args.worktree, *args.host_worktree]
    if len({str(path.resolve()) for path in paths}) != len(paths):
        raise ValueError("a worktree may appear only once in a batch")
    for worker in paths:
        if worker.resolve() == root:
            raise ValueError("integration checkout cannot be its own worker")
        _clean(worker)
    lanes = [asdict(fanout_retire.snapshot(root, path, owned=owned))
             for owned, selected in ((True, args.worktree), (False, args.host_worktree))
             for path in selected]
    worktree._branch(root, args.remote)  # Ref-safe literal, never an option or URL.
    state: Batch = {
        "version": 1, "batch": args.batch, "root": str(root),
        "base": _git(root, "rev-parse", "HEAD"),
        "branch": _git(root, "symbolic-ref", "--short", "HEAD"),
        "remote": args.remote, "cold": args.cold,
        "full_ci": getattr(args, "full_ci", False),
        "reading_base": _reading_base(root, args.reading_base), "deferred": args.defer,
        "lanes": lanes, "retired": {}, "ci": None, "status": "initialized",
    }
    _save(path, state)
    return state


def _merge_message(root: Path, lane: fanout_retire.LaneRecord) -> str:
    # Keep the integration subject useful when reviewing local main.
    name = lane.branch or lane.lane
    latest = _git(root, "log", "-1", "--no-merges", "--format=%s", f"HEAD..{lane.head}")
    return f"Merge {name}: {latest}" if latest else f"Merge {name}"


def integrate(root: Path, state: Batch, path: Path) -> None:
    _checkout(root, state)
    for raw in state["lanes"]:
        lane = fanout_retire.validate_record(raw)
        if lane.path in state["retired"]:
            continue
        _clean(Path(lane.path))
        current = fanout_retire.snapshot(root, Path(lane.path), owned=lane.owned)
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


def _prepare(root: Path, paths: list[str], message: str | None, *, require_clean: bool = True) -> None:
    """Repair arithmetic; leave co-read and other judgment failures to the integrator."""
    if bool(paths) != bool(message):
        raise ValueError("--path and --message must be supplied together")
    normalized: list[str] = []
    # New deliverables must enter the index before the checker can see them.
    if paths:
        if _git(root, "diff", "--cached", "--name-only"):
            raise ValueError("index already contains staged changes; commit or unstage them first")
        for relative in paths:
            target = root / relative
            if (Path(relative).is_absolute() or not target.resolve().is_relative_to(root)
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
                          f"SHA-256 {receipts.digest(target)})", flush=True)
                else:
                    print(f"new file: {relative}\n{preview}", flush=True)
        _git(root, "--literal-pathspecs", "add", "--", *normalized)
    result = subprocess.run([sys.executable, str(root / "tools" / "run.py"), "check", "--fix"],
                            cwd=root, check=False, timeout=300)
    if result.returncode:
        raise ValueError("repair/check reported findings; resolve them and required co-reads before finish")
    if paths:
        # Repair may have changed named files. Other derived files remain unstaged
        # and prevent completion until the integrator explicitly selects them.
        for relative in normalized:
            print(_git(root, "--literal-pathspecs", "diff", "--", relative), flush=True)
        _git(root, "--literal-pathspecs", "add", "--", *normalized)
        if _git(root, "diff", "--cached", "--name-only"):
            _git(root, "commit", "-m", cast("str", message))
    if require_clean:
        try:
            _clean(root)
        except ValueError as err:
            raise ValueError(f"{err}\nInspect diffs and commit explicitly by path before rerunning fanout finish.") from err


_LANES_PREFIXES = (
    "tools/", "model/", "rtl/", "proofs/", "corpus/", "firmware/",
    "kernel/", "components/", "interfaces/",
    "docs/implementation/contracts/", "docs/hardware/",
)
_COMPOSE_PATHS = frozenset({
    "tools/corpus-image-baseline.json",
    "tools/vos/corpus_images.py",
    "tools/vos/block_authority.py",
})
_EVIDENCE_PATHS = frozenset({
    "tools/vos/cli/model.py",
    "tools/vos/cli/evidence.py",
    "tools/vos/python_dependencies.py",
})
_SELFTEST_K24_PATHS = frozenset({
    "docs/spec.md",
    "tools/vos/cli/selftest.py",
})
_SELFTEST_K24 = ("selftest", "--rule", "K-24")


def _is_ci_surface(path: str) -> bool:
    return path.startswith((".github/", "tools/ci/")) or path == "tools/vos/ci_scope.py"


_PRECOMPLETION_RULES: tuple[tuple[tuple[str, ...], Callable[[str], bool]], ...] = (
    (("typecheck",), lambda p: p.startswith("tools/")),
    (("test", "--only", "test_lanes"), lambda p: p.startswith(_LANES_PREFIXES)),
    (("test", "--only", "test_retained_evidence"),
     lambda p: p.startswith(("tools/", "docs/implementation/retained-evidence/"))
     or p.endswith((".md", ".json"))),
    (("test", "--only", "test_compose"),
     lambda p: p.startswith("corpus/") or p in _COMPOSE_PATHS),
    (("test", "--only", "test_sail_emitter_qualification"),
     lambda p: p.startswith(("model/", "docs/implementation/retained-evidence/q35"))
     or p == "tools/ci/sail_emitter_qualification.py"),
    (("test", "--only", "test_ci_"), _is_ci_surface),
    (("test", "--only", "test_instrument_route"), _is_ci_surface),
    (("test", "--only", "test_fanout_ci"), _is_ci_surface),
    (("test", "--only", "test_guest_report"), _is_ci_surface),
    (("test", "--only", "test_boot_crypto_plan"), _is_ci_surface),
    (("test", "--only", "test_evidence"), lambda p: p in _EVIDENCE_PATHS),
    (_SELFTEST_K24, lambda p: p in _SELFTEST_K24_PATHS),
)
_ALL_PRECOMPLETION: tuple[tuple[str, ...], ...] = tuple(
    command for command, _ in _PRECOMPLETION_RULES
)


def _precompletion_commands(selection: ci_scope.Selection | None) -> tuple[tuple[str, ...], ...]:
    """Select local preparation checks needed for the settled changed paths."""
    if selection is None or selection["reason"] not in {"changed paths", "guest override"}:
        return _ALL_PRECOMPLETION
    paths = selection["paths"]
    return tuple(
        command for command, matches in _PRECOMPLETION_RULES
        if any(matches(path) for path in paths)
    )


def _run_precompletion(root: Path, command: tuple[str, ...]) -> tuple[str, int]:
    label = " ".join(command)
    # K-24 exercises the [repair path](selftest.py#_repair_path) with five sequential checker calls.
    timeout_seconds = 900 if command == _SELFTEST_K24 else 300
    result = subprocess.run([sys.executable, str(root / "tools" / "run.py"), *command],
                            cwd=root, check=False, timeout=timeout_seconds,
                            env={**os.environ, "VOS_ARENAPLAN_OFFLINE": "1"})
    return label, result.returncode


def _precompletion(root: Path, selection: ci_scope.Selection | None = None) -> None:
    """Focused feedback for recurring integration failures; hosted gates still decide."""
    commands = _precompletion_commands(selection)
    omitted = [" ".join(cmd) for cmd in _ALL_PRECOMPLETION if cmd not in commands]
    if omitted:
        print("Local preparation omitted for unchanged surfaces (not required): "
              + ", ".join(omitted), flush=True)
    if not commands:
        return
    for command in commands:
        print(f"Before local completion: {' '.join(command)}", flush=True)
    if len(commands) == 1:
        results = [_run_precompletion(root, commands[0])]
    else:
        with ThreadPoolExecutor(max_workers=len(commands)) as pool:
            futures = [pool.submit(_run_precompletion, root, command) for command in commands]
            results = [future.result() for future in futures]
    for label, code in results:
        if code:
            raise ValueError(f"local preparation {label} exited {code}; lanes were not retired")


def _freeze_selection(root: Path, state: Batch, revision: str, path: Path) -> ci_scope.Selection:
    """Freeze advisory CI scope without contacting or updating a remote."""
    previous = state.get("selection")
    if previous is not None and previous["revision"] == revision:
        return ci_scope.validate_selection(previous, revision)
    base: str | None = None
    try:
        worktree._branch(root, state["remote"])
        answer = _git(root, "rev-parse", "--verify", "--quiet",
                      f"refs/remotes/{state['remote']}/main^{{commit}}")
        if _COMMIT.fullmatch(answer):
            base = answer
    except OSError, ValueError, subprocess.SubprocessError:
        # Missing local history cannot authorize omissions.
        pass
    selection = ci_scope.select_changes(
        root, base, revision,
        force_full=bool(state.get("full_ci") or "full_ci" not in state),
        force_guest=bool(state["cold"] or state.get("reading_base")))
    if state.get("revision") != revision:
        state.pop("revision", None)
    state["selection"] = selection
    _save(path, state)
    print(f"Recommended CI from local tracking base {selection['base'] or 'unavailable'}: "
          f"{selection['reason']}; "
          f"guest lanes: {', '.join(selection['guest_lanes']) or 'none'}", flush=True)
    return selection


def _settled(root: Path, state: Batch, revision: str) -> None:
    _checkout(root, state)
    _clean(root)
    if _git(root, "rev-parse", "HEAD") != revision:
        raise ValueError("integration revision changed during local preparation or retirement")


def finish(root: Path, state: Batch, path: Path, args: argparse.Namespace) -> bool:
    _checkout(root, state)
    if state["status"] == "complete":
        _clean(root)
        ci = state["ci"]
        revision = state.get("revision") or (ci["revision"] if ci is not None else None)
        if revision is None or revision != _git(root, "rev-parse", "HEAD"):
            raise ValueError("completed batch inputs changed; initialize a new batch")
        return True
    retiring = state["status"] == "retiring"
    if not retiring:
        integrate(root, state, path)
    ci = state["ci"]
    prepared = state.get("revision") or (
        ci["revision"] if retiring and ci is not None else None)
    head = _git(root, "rev-parse", "HEAD")
    # A retirement fix may itself need a new local revision. Already removed workers
    # resume through the retirement module's durable removal receipts; an unchanged
    # retiring resume skips repeating check --fix while still requiring a clean tree.
    if retiring and not args.path and not args.message and prepared == head:
        _clean(root)
        revision = head
        _reading_settled(root, state, revision)
        _freeze_selection(root, state, revision, path)
    elif not args.path and not args.message and prepared != head and _is_clean(root):
        revision = head
        _reading_settled(root, state, revision)
        selection = _freeze_selection(root, state, revision, path)
        if selection["host_full"]:
            def run_prepare() -> None:
                _prepare(root, [], None, require_clean=False)

            def run_precompletion() -> None:
                _precompletion(root, selection)

            prep_err: BaseException | None = None
            precomp_err: BaseException | None = None
            with ThreadPoolExecutor(max_workers=2) as pool:
                prep_future = pool.submit(run_prepare)
                precomp_future = pool.submit(run_precompletion)
                try:
                    prep_future.result()
                except BaseException as err:
                    prep_err = err
                try:
                    precomp_future.result()
                except BaseException as err:
                    precomp_err = err
            if prep_err is not None:
                raise prep_err
            _checkout(root, state)
            try:
                _clean(root)
            except ValueError as err:
                raise ValueError(
                    f"{err}\nInspect diffs and commit explicitly by path before rerunning fanout finish."
                ) from err
            if _git(root, "rev-parse", "HEAD") != revision:
                raise ValueError("integration revision changed during local preparation or retirement")
            if precomp_err is not None:
                raise precomp_err
        else:
            _prepare(root, [], None)
            print("Prose-only changes: omit unchanged Python preparation checks", flush=True)
            _settled(root, state, revision)
    else:
        _prepare(root, args.path, args.message)
        revision = _git(root, "rev-parse", "HEAD")
        _reading_settled(root, state, revision)
        selection = _freeze_selection(root, state, revision, path)
        if prepared != revision:
            if selection["host_full"]:
                _precompletion(root, selection)
            else:
                print("Prose-only changes: omit unchanged Python preparation checks", flush=True)
        _settled(root, state, revision)
    state["revision"] = revision
    state["status"] = "retiring"
    _save(path, state)
    for index, raw in enumerate(state["lanes"]):
        if index > 0:
            _settled(root, state, revision)
        lane = fanout_retire.validate_record(raw)
        if lane.path not in state["retired"]:
            state["retired"][lane.path] = fanout_retire.retire(
                root, lane, revision, path.parent / "retained")
            _save(path, state)
    if state["lanes"]:
        _settled(root, state, revision)
    state["status"] = "complete"
    _save(path, state)
    return True


def complete(root: Path, args: argparse.Namespace, path: Path) -> Batch:
    """Initialize, integrate, repair, run scoped preparation and retire in one command."""
    if bool(args.path) != bool(args.message):
        raise ValueError("--path and --message must be supplied together")
    if args.path and (args.worktree or args.host_worktree):
        raise ValueError("--path and --message cannot be combined with worker lanes in complete; "
                         "merge clean lanes first, then resume with fanout finish --path ... --message ...")
    state = initialize(root, args, allow_dirty=bool(args.path))
    finish(root, state, path, args)
    return state


def _add_init_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--worktree", metavar="PATH", action="append", type=Path, default=[],
                        help="batch-owned worktree to integrate and retire (repeatable)")
    parser.add_argument("--host-worktree", metavar="PATH", action="append", type=Path, default=[],
                        help="host-owned worktree to integrate and retain (repeatable)")
    parser.add_argument("--remote", metavar="NAME", default="origin",
                        help="remote whose local main tracking ref determines the CI recommendation")
    parser.add_argument("--cold", action="store_true", help="record a need for cold Guest CI and fresh proofs")
    parser.add_argument("--full-ci", action="store_true",
                        help="recommend every Host CI check and Guest CI lane regardless of changed paths")
    parser.add_argument("--reading-base", metavar="COMMIT",
                        help="full lowercase SHA of a commit main's head descends from; "
                             "Guest CI's proofs lane reads that commit's proofs and compares "
                             "them with the settled revision's (default: no reading)")
    parser.add_argument("--defer", metavar="CHECK", action="append", default=[],
                        help="acceptance check outside CI")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(suggest_on_error=True, prog="run.py fanout", description=__doc__)
    subs = parser.add_subparsers(dest="command", required=True)
    init = subs.add_parser("init", suggest_on_error=True, help="record completed worker handoffs and batch ownership")
    _add_init_args(init)
    joining = subs.add_parser("integrate", suggest_on_error=True, help="merge recorded worker commits, stopping on conflicts")
    finishing = subs.add_parser("finish", suggest_on_error=True, help="repair, record local CI recommendations and retire")
    completing = subs.add_parser("complete", suggest_on_error=True,
                                 help="init, integrate and finish a batch in one command")
    _add_init_args(completing)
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
        with _exclusive(root):
            if args.command == "init":
                state = initialize(root, args)
            elif args.command == "complete":
                state = complete(root, args, path)
                print("Local batch complete. The user owns pushing, Host CI and Guest CI; "
                      "no hosted verdict was requested.")
            else:
                state = _load(path, root)
                if args.command == "integrate":
                    integrate(root, state, path)
                elif args.command == "finish":
                    finish(root, state, path, args)
                    print("Local batch complete. The user owns pushing, Host CI and Guest CI; "
                          "no hosted verdict was requested.")
            print(json.dumps(state, indent=2))
            print(f"Journal: {path}")
    except (OSError, ValueError, fanout_ci.CIError, subprocess.SubprocessError) as err:
        print(f"fanout failed: {err}", file=sys.stderr)
        if args.command == "complete" and path is not None and path.exists():
            runner = "python" if sys.platform == "win32" else "python3"
            print(f"Resume after resolving with: {runner} tools/run.py fanout finish {args.batch}",
                  file=sys.stderr)
        return 1
    return 0
