# SPDX-License-Identifier: Apache-2.0
"""FreeHold repair, CI selection and local preparation policy for GitFanout."""

import argparse
import os
import re
import subprocess
import sys
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NotRequired, override

from gitfanout.manager import (
    Batch as BaseBatch,
)
from gitfanout.manager import (
    FanoutError,
    Manager,
    _clean,
    _git,
    _is_clean,
    _save,
    _settled,
)

from vos import ci_scope, fanout_ci
from vos.cli.worktree import worktree
from vos.corpus import find_root
from vos.fanout_retire import retire

_COMMIT = re.compile(r"[0-9a-f]{40}")


class Batch(BaseBatch):
    remote: str
    cold: bool
    reading_base: NotRequired[str | None]
    full_ci: NotRequired[bool]
    selection: NotRequired[ci_scope.Selection]
    ci: fanout_ci.CIState | None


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
                            env={**os.environ, "VOS_ARENAPLAN_OFFLINE": "1", "GITFANOUT_OFFLINE": "1"})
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


class FreeHold(Manager[Batch]):
    policy = "freehold"
    legacy_statuses = frozenset({"published", "host-pending", "guest-pending", "publishing"})
    completion = ("Local batch complete. The user owns pushing, Host CI and Guest CI. "
                  "No hosted verdict was requested.")

    @override
    def add_options(self, parser: argparse.ArgumentParser) -> None:
        parser.add_argument("--remote", metavar="NAME", default="origin",
                            help="remote whose local main tracking ref determines the CI recommendation")
        parser.add_argument("--cold", action="store_true", help="record a need for cold Guest CI and fresh proofs")
        parser.add_argument("--full-ci", action="store_true",
                            help="recommend every Host CI check and Guest CI lane regardless of changed paths")
        parser.add_argument("--reading-base", metavar="COMMIT",
                            help="full lowercase SHA of a commit main's head descends from; "
                                 "Guest CI's proofs lane reads that commit's proofs and compares "
                                 "them with the settled revision's (default: no reading)")

    @override
    def options(self, root: Path, args: argparse.Namespace) -> dict[str, object]:
        worktree._branch(root, args.remote)
        return {"remote": args.remote, "cold": args.cold, "ci": None,
                "full_ci": getattr(args, "full_ci", False),
                "reading_base": _reading_base(root, args.reading_base)}

    @override
    def validate_options(self, state: Batch) -> None:
        value = state
        if not isinstance(value.get("remote"), str) or not value["remote"]:
            raise ValueError("invalid batch remote")
        if not isinstance(value.get("cold"), bool):
            raise FanoutError("invalid cold policy")
        if "full_ci" in value and type(value["full_ci"]) is not bool:
            raise FanoutError("invalid full CI policy")
        reading_base = value.get("reading_base")
        if reading_base is not None and (not isinstance(reading_base, str)
                                         or not _COMMIT.fullmatch(reading_base)):
            raise FanoutError("invalid reading base")
        if "ci" not in value:
            raise ValueError("missing CI journal")
        if any(retire.validate_record(lane).log_root is None for lane in value["lanes"]):
            raise ValueError("missing FreeHold log root")
        if value["ci"] is not None:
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
            if ((value["cold"] or reading_base is not None or value.get("full_ci", False))
                    and selection["guest_lanes"] != list(ci_scope.ALL_GUEST_LANES)):
                raise ValueError("cold, full CI and proof reading require every guest lane")
            if (value["ci"] is not None
                    and value["ci"]["revision"] == selection["revision"]
                    and "selection" in value["ci"]
                    and value["ci"].get("selection") != selection):
                raise ValueError("CI selection differs from the batch")
        elif (value["ci"] is not None and "selection" in value["ci"]
              and value.get("revision", value["ci"]["revision"]) == value["ci"]["revision"]):
            raise ValueError("CI selection is missing from the batch")

    @override
    def repair(self, root: Path) -> None:
        result = subprocess.run([sys.executable, str(root / "tools" / "run.py"), "check", "--fix"],
                                cwd=root, check=False, timeout=300)
        if result.returncode:
            raise ValueError("repair/check reported findings; resolve them and required co-reads before finish")

    @override
    def completed_revision(self, state: Batch) -> str | None:
        ci = state["ci"]
        return state.get("revision") or (ci["revision"] if ci is not None else None)

    @override
    def settle(self, root: Path, state: Batch, path: Path, args: argparse.Namespace) -> str:
        head = _git(root, "rev-parse", "HEAD")
        if (state["status"] == "retiring" and not args.path and not args.message
                and self.completed_revision(state) == head):
            _clean(root)
            _reading_settled(root, state, head)
            _freeze_selection(root, state, head, path)
            return head

        if args.path or args.message or not _is_clean(root):
            self._prepare(root, args.path, args.message)
            revision = _git(root, "rev-parse", "HEAD")
            _reading_settled(root, state, revision)
            selection = _freeze_selection(root, state, revision, path)
            if selection["host_full"]:
                _precompletion(root, selection)
            else:
                print("Prose-only changes: omit unchanged Python preparation checks", flush=True)
            return revision

        _reading_settled(root, state, head)
        selection = _freeze_selection(root, state, head, path)
        if selection["host_full"]:
            with ThreadPoolExecutor(max_workers=2) as pool:
                repair = pool.submit(self._prepare, root, [], None, require_clean=False)
                checks = pool.submit(_precompletion, root, selection)
                repair.result()
            _settled(root, state, head)
            checks.result()
        else:
            self._prepare(root, [], None)
            print("Prose-only changes: omit unchanged Python preparation checks", flush=True)
        return head


manager = FreeHold()


def main(argv: list[str] | None = None) -> int:
    try:
        return manager.main(argv, find_root=find_root, prog="run.py fanout",
                            resume="tools/run.py fanout")
    except fanout_ci.CIError as err:
        print(f"fanout failed: {err}", file=sys.stderr)
        return 1
