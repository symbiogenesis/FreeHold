# SPDX-License-Identifier: Apache-2.0
"""Batch integration preserves worker ancestry, the journal and explicit commit paths."""

import hashlib
import io
import json
import sys
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from gitfanout.manager import _exclusive, _location

from tests.fanout_fixture import commit, finish_args, fixture, git, init, refuses
from tests.harness import Case, ensure
from vos import ci_scope, fanout_ci
from vos.cli import fanout
from vos.fanout_retire import retire as fanout_retire

# Each case builds its own repository, remote and lane through fanout_fixture, so the
# cases share no state, and a sharded run spreads them over every shard
# (vos/cli/test.py).
INDEPENDENT_CASES = True


def _roundtrip_and_handoff() -> None:
    with fixture() as (root, lane, _):
        (lane / "worker.txt").write_text("landed\n", encoding="utf-8")
        git(lane, "add", "--", "worker.txt")
        head = commit(lane, "worker")
        state, path = init(root, lane)
        ensure(fanout.manager._load(path, root) == state, "journal round-trips")
        fanout.manager.integrate(root, state, path)
        git(root, "merge-base", "--is-ancestor", head, "HEAD")
        ensure((root / "worker.txt").read_text(encoding="utf-8") == "landed\n",
               "worker changes reach integration")
        ensure(git(root, "log", "-1", "--format=%s") == "Merge work/worker: worker",
               "the merge subject names the lane and its work")
        revision = git(root, "rev-parse", "HEAD")
        fanout.manager.integrate(root, state, path)
        ensure(git(root, "rev-parse", "HEAD") == revision, "resume does not merge twice")
        commit(lane, "changed handoff")
        refuses(lambda: fanout.manager.integrate(root, state, path), "handoff changed")


def _conflict() -> None:
    with fixture() as (root, lane, _):
        (lane / "README.md").write_text("worker\n", encoding="utf-8")
        git(lane, "add", "--", "README.md")
        commit(lane, "worker edit")
        (root / "README.md").write_text("integrator\n", encoding="utf-8")
        git(root, "add", "--", "README.md")
        commit(root, "integrator edit")
        state, path = init(root, lane)
        refuses(lambda: fanout.manager.integrate(root, state, path), "")
        ensure("UU README.md" in git(root, "status", "--porcelain"),
               "conflict left for integrator, never reset")
        ensure(lane.exists() and state["ci"] is None, "conflict neither dispatches nor retires")


def _paths_and_journal() -> None:
    with fixture() as (root, lane, _):
        refuses(lambda: _location(root, "../escape"), "portable")
        state, path = init(root, lane)
        refuses(lambda: init(root, lane), "already exists")
        value = dict(state)
        value["root"] = str(lane)
        path.write_text(json.dumps(value), encoding="utf-8")
        refuses(lambda: fanout.manager._load(path, root), "different integration")
        fanout._save(path, state)
        refuses(lambda: fanout.manager._prepare(root, ["../outside"], "bad"), "individual file")
        refuses(lambda: fanout.manager._prepare(root, ["tools"], "bad"), "individual file")
        refuses(lambda: fanout.manager._prepare(root, ["README.md"], None), "together")
        with _exclusive(root):
            refuses(lambda: _lock_again(root), "another fanout")


def _lock_again(root: Path) -> None:
    with _exclusive(root):
        raise AssertionError("second lock must be refused")


def _compatible_native_lock() -> None:
    """A worker with the earlier native lock must still exclude the current one."""
    with fixture() as (root, _, _):
        lock = _location(root, "lock").parent / ".lock"
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_bytes(b"0")
        with lock.open("r+b") as peer:
            if sys.platform == "win32":
                import msvcrt
                msvcrt.locking(peer.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(peer.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            refuses(lambda: _lock_again(root), "another fanout")
        lock_api = "msvcrt.locking" if sys.platform == "win32" else "fcntl.flock"
        with patch(lock_api, side_effect=OSError("unavailable")):
            try:
                _lock_again(root)
            except ValueError as error:
                ensure(str(error.__cause__) == "unavailable", "native failure must be reported")
            else:
                raise AssertionError("unavailable native locks must refuse integration")
        with _exclusive(root):
            refuses(lambda: _lock_again(root), "another fanout")
        ensure(lock.read_bytes() == b"0", "the lock must stay present and retain its contents")


def _explicit_commit() -> None:
    with fixture() as (root, _, _):
        (root / "deliverable.txt").write_text("new\n", encoding="utf-8")
        (root / "unrelated.txt").write_text("other session\n", encoding="utf-8")
        refuses(lambda: fanout.manager._prepare(root, ["deliverable.txt"], "deliver explicit file"),
                 "uncommitted inputs")
        ensure(git(root, "show", "HEAD:deliverable.txt") == "new", "explicit path committed")
        ensure("?? unrelated.txt" in git(root, "status", "--porcelain"),
               "another session's work is not staged")


def _explicit_binary_commit() -> None:
    with fixture() as (root, _, _):
        payload = b"\x1f\x8b\x08\x00\xff\xfe\x80\r\n"
        (root / "evidence.gz").write_bytes(payload)
        (root / "unrelated.txt").write_text("other session\n", encoding="utf-8")
        output = StringIO()
        with redirect_stdout(output):
            refuses(lambda: fanout.manager._prepare(root, ["evidence.gz"], "deliver binary file"),
                     "uncommitted inputs")
        preview = output.getvalue()
        ensure(f"new binary file: evidence.gz ({len(payload)} bytes; "
               f"SHA-256 {hashlib.sha256(payload).hexdigest()})" in preview,
               f"a binary deliverable needs a reviewable content identity: {preview}")
        held = git(root, "rev-parse", "HEAD:evidence.gz")
        expected = git(root, "hash-object", "--", "evidence.gz")
        ensure(held == expected and (root / "evidence.gz").read_bytes() == payload,
               "explicit binary staging must preserve the exact deliverable bytes")
        ensure(git(root, "diff-tree", "--no-commit-id", "--name-only", "-r", "HEAD")
               == "evidence.gz" and not git(root, "diff", "--cached", "--name-only")
               and "?? unrelated.txt" in git(root, "status", "--porcelain"),
               "binary handoff must commit only the explicitly selected file")


def _reading_base_fixed_at_init() -> None:
    with fixture() as (root, lane, _):
        base = git(root, "rev-parse", "HEAD")
        head = commit(root, "settled on main")
        unmerged = commit(lane, "worker only")
        tree = git(root, "rev-parse", f"{base}^{{tree}}")
        # Git peels an annotated tag to its commit, so only comparing the named commit
        # with the value refuses the tag object's SHA.
        git(root, "-c", "tag.gpgSign=false", "tag", "-a", "-m", "reading base", "named", base)
        tag = git(root, "rev-parse", "named")
        # Guest CI's dispatch check takes only a full lowercase commit SHA.
        for value, fragment in ((base[:7], "full lowercase"), ("A" * 40, "full lowercase"),
                                ("", "full lowercase"), (f"{base}\n", "full lowercase"),
                                ("f" * 40, "names no commit"), (tree, "names no commit"),
                                (tag, "names no commit"), (unmerged, "not an ancestor")):
            refuses(lambda value=value: init(root, lane, value), fragment)
            ensure(not (root / "out/fanout/example/state.json").exists(),
                   f"a refused reading base {value!r} recorded a batch")
        state, path = init(root, lane, base)
        ensure(state["reading_base"] == base, "init fixes the reading base in the journal")
        ensure(fanout.manager._load(path, root) == state, "the reading base round-trips")
        # A CI record must name the batch's reading base, or none where the batch has none.
        state["ci"] = fanout_ci.new_state("example/repo", "main", head, True)
        fanout._save(path, state)
        refuses(lambda: fanout.manager._load(path, root), "CI reading base differs")
        state["ci"] = fanout_ci.new_state("example/repo", "main", head, True, base)
        fanout._save(path, state)
        ensure(fanout.manager._load(path, root) == state, "an agreeing CI record loads")
    with fixture() as (root, lane, _):
        state, path = init(root, lane)
        ensure(state["reading_base"] is None, "without the option a batch names no reading base")
        # A journal without the field resumes with no reading base.
        legacy = {key: value for key, value in state.items() if key != "reading_base"}
        path.write_text(json.dumps(legacy), encoding="utf-8")
        ensure(fanout.manager._load(path, root).get("reading_base") is None,
               "a journal without the field names no reading base")
        for bad in ("A" * 40, "a" * 7, 5, ""):
            path.write_text(json.dumps({**legacy, "reading_base": bad}), encoding="utf-8")
            refuses(lambda: fanout.manager._load(path, root), "invalid reading base")


def _dirty_handoff() -> None:
    with fixture() as (root, lane, _):
        state, path = init(root, lane)
        (lane / "uncommitted.txt").write_text("work in progress", encoding="utf-8")
        refuses(lambda: fanout.manager.integrate(root, state, path), "uncommitted inputs")
        ensure(state["status"] == "initialized", "dirty worker never enters integration")


def _local_revision_shape() -> None:
    with fixture() as (root, lane, _):
        state, path = init(root, lane)
        for bad in ("", "A" * 40, "a" * 7, 5, None):
            path.write_text(json.dumps({**state, "revision": bad}), encoding="utf-8")
            refuses(lambda: fanout.manager._load(path, root), "revision")
        revision = git(root, "rev-parse", "HEAD")
        path.write_text(json.dumps({**state, "revision": revision}), encoding="utf-8")
        ensure(fanout.manager._load(path, root).get("revision") == revision,
               "the settled local revision is a full lowercase commit identity")


def _complete_oneshot_and_resume() -> None:
    with fixture() as (root, lane, _):
        (lane / "worker.txt").write_text("oneshot\n", encoding="utf-8")
        git(lane, "add", "--", "worker.txt")
        head = commit(lane, "worker oneshot")
        out = io.StringIO()
        with (patch.object(fanout, "find_root", return_value=root),
              patch.object(fanout_retire, "_guest", return_value={}),
              redirect_stdout(out)):
            ensure(fanout.main(["complete", "oneshot", "--worktree", str(lane)]) == 0,
                   "one-shot complete integrates and retires cleanly")
        git(root, "merge-base", "--is-ancestor", head, "HEAD")
        ensure(not lane.exists() and not git(root, "branch", "--list", "work/worker"),
               "one-shot complete retires the worker checkout and branch")
        ensure("Local batch complete" in out.getvalue(), out.getvalue())

    with fixture() as (root, _, _):
        (root / "deliverable.txt").write_text("integrator\n", encoding="utf-8")
        with (patch.object(fanout, "find_root", return_value=root),
              patch.object(fanout_retire, "_guest", return_value={}),
              redirect_stdout(io.StringIO())):
            ensure(fanout.main(["complete", "integrator-only", "--path", "deliverable.txt",
                                "--message", "deliver explicit file"]) == 0,
                   "integrator-only complete commits explicit paths and finishes")
        ensure(git(root, "show", "HEAD:deliverable.txt") == "integrator"
               and not git(root, "status", "--porcelain"),
               "clean integrator-only complete commits deliverable and leaves clean tree")

    with fixture() as (root, _, _):
        (root / "deliverable.txt").write_text("integrator\n", encoding="utf-8")
        (root / "unrelated.txt").write_text("other session\n", encoding="utf-8")
        err = io.StringIO()
        with (patch.object(fanout, "find_root", return_value=root),
              redirect_stdout(io.StringIO()), redirect_stderr(err)):
            ensure(fanout.main(["complete", "integrator-dirty", "--path", "deliverable.txt",
                                "--message", "deliver explicit file"]) == 1,
                   "integrator-only complete refuses completion while unrelated files stay uncommitted")
        ensure(git(root, "show", "HEAD:deliverable.txt") == "integrator"
               and "?? unrelated.txt" in git(root, "status", "--porcelain")
               and "uncommitted inputs" in err.getvalue()
               and "fanout finish integrator-dirty" in err.getvalue(),
               "explicit complete commits only named path, preserves unrelated files, and prints resume hint")

    with fixture() as (root, lane, _):
        (root / "deliverable.txt").write_text("dirty\n", encoding="utf-8")
        err = io.StringIO()
        with patch.object(fanout, "find_root", return_value=root), redirect_stderr(err):
            ensure(fanout.main(["complete", "bad-combo", "--worktree", str(lane),
                                "--path", "deliverable.txt", "--message", "bad"]) == 1,
                   "complete refuses combining --path with worker lanes")
        ensure("cannot be combined with worker lanes" in err.getvalue(), err.getvalue())
        ensure(not (root / "out/fanout/bad-combo/state.json").exists(),
               "refused complete writes no journal")

    with fixture() as (root, lane, _):
        (lane / "README.md").write_text("worker\n", encoding="utf-8")
        git(lane, "add", "--", "README.md")
        commit(lane, "worker edit")
        (root / "README.md").write_text("integrator\n", encoding="utf-8")
        git(root, "add", "--", "README.md")
        commit(root, "integrator edit")
        err = io.StringIO()
        with patch.object(fanout, "find_root", return_value=root), redirect_stderr(err):
            ensure(fanout.main(["complete", "conflict-batch", "--worktree", str(lane)]) == 1,
                   "conflict stops one-shot complete")
        ensure("UU README.md" in git(root, "status", "--porcelain")
               and "fanout finish conflict-batch" in err.getvalue()
               and (root / "out/fanout/conflict-batch/state.json").is_file()
               and lane.exists(),
               "conflict preserves merge state, journal, lane and prints finish resume hint")
        (root / "README.md").write_text("resolved\n", encoding="utf-8")
        git(root, "add", "--", "README.md")
        commit(root, "resolve conflict")
        with (patch.object(fanout, "find_root", return_value=root),
              patch.object(fanout_retire, "_guest", return_value={}),
              redirect_stdout(io.StringIO())):
            ensure(fanout.main(["finish", "conflict-batch"]) == 0,
                   "finish resumes after conflict resolution")
        ensure(not lane.exists(), "resumed finish retires the lane")


def _precompletion_surface_selectors() -> None:
    def sel(paths: list[str], *, reason: str = "changed paths",
            base: str | None = "b" * 40) -> ci_scope.Selection:
        decision = ci_scope.classify(paths) if reason in {"changed paths", "guest override"} else {
            "host_full": True, "model_hooks": True, "guest_lanes": ["model", "rtl", "proofs"]}
        return {**decision, "base": base, "revision": "a" * 40, "paths": paths, "reason": reason}

    ensure(len(set(fanout._ALL_PRECOMPLETION)) == len(fanout._ALL_PRECOMPLETION),
           "precompletion command catalog must not contain duplicates")
    ensure(fanout._precompletion_commands(None) == fanout._ALL_PRECOMPLETION,
           "missing selection runs all precompletion checks")
    for reason in ("full override", "comparison unavailable", "empty comparison"):
        base = "b" * 40 if reason == "full override" else None
        paths = ["README.md"] if reason == "full override" else []
        ensure(fanout._precompletion_commands(sel(paths, reason=reason, base=base)) == fanout._ALL_PRECOMPLETION,
               f"{reason} runs all precompletion checks")

    compose_cmd = ("test", "--only", "test_compose")
    for path in ("corpus/sample.s", "tools/corpus-image-baseline.json",
                 "tools/vos/corpus_images.py", "tools/vos/block_authority.py"):
        selected = fanout._precompletion_commands(sel([path]))
        ensure(compose_cmd in selected and len(set(selected)) == len(selected),
               f"{path} must select test_compose without duplicates: {selected}")

    sail_cmd = ("test", "--only", "test_sail_emitter_qualification")
    for path in ("model/core.sail", "tools/ci/sail_emitter_qualification.py",
                 "docs/implementation/retained-evidence/q35",
                 "docs/implementation/retained-evidence/q35o-scope-20261023/manifest.json"):
        selected = fanout._precompletion_commands(sel([path]))
        ensure(sail_cmd in selected and len(set(selected)) == len(selected),
               f"{path} must select test_sail_emitter_qualification without duplicates: {selected}")

    ci_cmds = (
        ("test", "--only", "test_ci_"),
        ("test", "--only", "test_instrument_route"),
        ("test", "--only", "test_fanout_ci"),
        ("test", "--only", "test_guest_report"),
        ("test", "--only", "test_boot_crypto_plan"),
    )
    for path in (".github/workflows/host-gates.yml", "tools/ci/bootstrap_guest.py", "tools/vos/ci_scope.py"):
        selected = fanout._precompletion_commands(sel([path]))
        ensure(all(cmd in selected for cmd in ci_cmds) and len(set(selected)) == len(selected),
               f"{path} must select all CI surface tests without duplicates: {selected}")

    combined = fanout._precompletion_commands(sel([
        ".github/workflows/host-gates.yml",
        "tools/ci/sail_emitter_qualification.py",
        "tools/vos/ci_scope.py",
    ]))
    ensure(len(set(combined)) == len(combined) and sail_cmd in combined and all(cmd in combined for cmd in ci_cmds),
           f"overlapping CI and emitter paths must deduplicate cleanly: {combined}")

    evidence_cmd = ("test", "--only", "test_evidence")
    for path in ("tools/vos/cli/model.py", "tools/vos/cli/evidence.py", "tools/vos/python_dependencies.py"):
        selected = fanout._precompletion_commands(sel([path]))
        ensure(evidence_cmd in selected and len(set(selected)) == len(selected),
               f"{path} must select test_evidence without duplicates: {selected}")

    k24_cmd = ("selftest", "--rule", "K-24")
    with patch.object(fanout, "subprocess") as runner:
        runner.run.return_value.returncode = 1
        for command in fanout._ALL_PRECOMPLETION:
            label, code = fanout._run_precompletion(Path(), command)
            ensure(code == 1 and label == " ".join(command), "preparation must preserve failed verdicts")
            ensure(runner.run.call_args.kwargs["timeout"] == (900 if command == k24_cmd else 300),
                   "only the K-24 repair sequence gets a longer deadline")
    ensure(ci_scope.classify(["docs/spec.md"])["host_full"] is True,
           "docs/spec.md must classify as executable prose so precompletion runs")
    ensure(fanout._precompletion_commands(sel(["docs/spec.md"])) == (
        ("test", "--only", "test_retained_evidence"),
        k24_cmd,
    ), "docs/spec.md selects retained evidence and K-24 selftest")
    ensure(k24_cmd in fanout._precompletion_commands(sel(["tools/vos/cli/selftest.py"])),
           "tools/vos/cli/selftest.py selects K-24 selftest")

    ensure(fanout._precompletion_commands(sel(["corpus/sample.s"], reason="guest override")) == (
        ("test", "--only", "test_lanes"),
        compose_cmd,
    ), "guest override preserves changed-path precompletion scoping")

    for prose_path in ("README.md", "docs/background/critique.md", "model/doc/README.md"):
        ensure(not ci_scope.classify([prose_path])["host_full"],
               f"ordinary prose {prose_path} omits host_full precompletion")

    with fixture() as (root, lane, _):
        base = git(root, "rev-parse", "HEAD")
        git(root, "update-ref", "refs/remotes/origin/main", base)
        (lane / "README.md").write_text("prose only update\n", encoding="utf-8")
        git(lane, "add", "--", "README.md")
        commit(lane, "prose only change")
        state, path = init(root, lane)
        state["cold"] = False
        out = io.StringIO()
        with (patch.object(fanout_retire, "_guest", return_value={}),
              patch.object(fanout, "_precompletion") as preparation,
              redirect_stdout(out)):
            ensure(fanout.manager.finish(root, state, path, finish_args()),
                   "prose-only batch completes")
            preparation.assert_not_called()
        ensure("Prose-only changes: omit unchanged Python preparation checks" in out.getvalue(),
               out.getvalue())


def cases() -> list[Case]:
    return [Case("journal, merge ancestry and changed handoff", _roundtrip_and_handoff),
            Case("precompletion surface selectors and prose omission", _precompletion_surface_selectors),
            Case("one-shot complete and conflict resume", _complete_oneshot_and_resume),
            Case("conflict remains for integrator", _conflict),
            Case("paths, journal identity and exclusive mutation", _paths_and_journal),
            Case("native lock compatibility and failure", _compatible_native_lock),
            Case("only explicit paths enter commit", _explicit_commit),
            Case("new binary files retain bytes and explicit ownership", _explicit_binary_commit),
            Case("reading base fixed at init and resumable without it",
                 _reading_base_fixed_at_init),
            Case("local revision has a strict commit identity", _local_revision_shape),
            Case("dirty handoff stops before integration", _dirty_handoff)]
