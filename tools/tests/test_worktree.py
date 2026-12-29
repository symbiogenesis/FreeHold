# SPDX-License-Identifier: Apache-2.0
"""Worktree provisioning preserves isolation and refuses stale or escaping destinations."""

import io
import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from functools import partial
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import env
from vos.cli.worktree import worktree

# Each case writes only under the sandbox repositories and temporary directories it
# creates, and patches only inside a `with`, so the cases share no state, and a sharded
# run spreads them over every shard (vos/cli/test.py).
INDEPENDENT_CASES = True

FILES = {".gitignore": "/.worktrees/\n", "README.md": "fixture\n"}


def _git(root: Path, *args: str) -> str:
    done = subprocess.run(["git", "-C", str(root), "-c", "user.name=Worktree test", "-c",
                           "user.email=worktree@example.invalid", "-c", "commit.gpgsign=false",
                           *args], capture_output=True, check=False, timeout=60)
    ensure(done.returncode == 0, f"fixture Git failed: {done.stderr!r}")
    return done.stdout.decode("utf-8").strip()


def _commit(root: Path, message: str = "fixture") -> str:
    _git(root, "commit", "--allow-empty", "-qm", message)
    return _git(root, "rev-parse", "HEAD")


def _refused(action: Callable[[], object], fragment: str) -> None:
    try:
        action()
    except worktree.WorktreeError as err:
        ensure(fragment in str(err), f"expected {fragment!r} in {err!r}")
    else:
        raise AssertionError(f"must refuse: {fragment}")


def _create_and_nested() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        first = worktree.create(root, "first-lane", base)
        path = root / ".worktrees" / "first-lane"
        ensure(first == {"path": str(path), "base": base, "head": base,
                         "branch": "work/first-lane", "exact_base": True,
                         "lane": "first-lane",
                         "lane_root": env.lane_root("first-lane").as_posix()},
               "dispatch receives the exact commit, the assigned absolute checkout, and "
               "the guest directory the lane's outputs land in")
        advanced = _commit(path)
        second = worktree.create(path, "second-lane", "HEAD", branch="review/second-lane")
        ensure(second["path"] == str(root / ".worktrees" / "second-lane"),
               "nested provisioning resolves the primary's root rather than nesting")
        ensure(second["lane"] == "second-lane"
               and second["lane_root"] == env.lane_root("second-lane").as_posix(),
               "the lane is git's own name for the checkout, whichever lane created it")
        listed = {record.path: record for record in worktree.registered(root)}
        ensure(listed[str(root)].lane == "" and listed[str(root)].lane_root
               == env.lane_root("").as_posix(),
               "the primary's outputs sit at the build root itself")
        ensure(second["base"] == advanced and second["head"] == advanced,
               "symbolic base resolves in the invoking lane, not the primary checkout")
        ensure(not (path / ".worktrees").exists(), "no worktree is placed inside another lane")
        ensure(not _git(root, "status", "--porcelain"), "ignored lanes do not dirty the primary")


def _freshness() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        _git(root, "branch", "work/old-branch")
        _refused(lambda: worktree.create(root, "old-branch", base), "branch already exists")
        destination = root / ".worktrees" / "empty-lane"
        destination.mkdir(parents=True)
        _refused(lambda: worktree.create(root, "empty-lane", base), "path already exists")
        worktree.create(root, "active-lane", base)
        _refused(lambda: worktree.create(root, "active-lane", base), "path already exists")
        ensure(not _git(root, "branch", "--list", "work/empty-lane"),
               "refusing a preexisting path cannot create a branch")


def _stale_registration() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        created = root / ".worktrees" / "stale-lane"
        worktree.create(root, "stale-lane", base)
        moved = root / ".worktrees" / "moved-lane"
        created.rename(moved)
        _refused(lambda: worktree.create(root, "stale-lane", base, branch="work/new-branch"),
                 "already registered")
        ensure(not _git(root, "branch", "--list", "work/new-branch"),
               "stale registration cannot allocate another branch")


def _ignore_required() -> None:
    with sandbox_tree({"README.md": "fixture\n"}) as root:
        base = _commit(root)
        _refused(lambda: worktree.create(root, "valid-lane", base), ".gitignore")
        ensure(not (root / ".worktrees").exists(), "missing ignore is rejected before writes")


def _checkout_ignore_required() -> None:
    for source in ("info", "global", "contained-global"):
        with sandbox_tree({"README.md": "fixture\n"}) as root, \
                tempfile.TemporaryDirectory(prefix="vos-global-ignore-") as td:
            base = _commit(root)
            excluded = (root / ".git" / "info" / "exclude" if source == "info"
                        else Path(td).resolve() / ".gitignore")
            if source == "contained-global":
                excluded = root / "other rules" / ".gitignore"
                excluded.parent.mkdir()
            excluded.write_text("/.worktrees/\n/native child/\n", encoding="utf-8")
            if source != "info":
                _git(root, "config", "core.excludesFile", str(excluded))
            _refused(partial(worktree.create, root, "valid-lane", base), ".gitignore")
            ensure(not (root / ".worktrees").exists(),
                   "machine-local exclusions cannot allocate a checkout directory")
            ensure(not _git(root, "branch", "--list", "work/valid-lane"),
                   "machine-local exclusions cannot allocate a branch")
            native = root / "native child"
            _git(root, "worktree", "add", "--detach", str(native), base)
            _refused(partial(worktree.verify, root, native, base), ".gitignore")
            (root / ".gitignore").write_text("/.worktrees/\n/native child/\n", encoding="utf-8")
            worktree.create(root, "valid-lane", base)
            worktree.verify(root, native, base, exact=True)
            (root / ".gitignore").write_text("/.worktrees/\n!/native child/\n", encoding="utf-8")
            _refused(partial(worktree.verify, root, native, base), ".gitignore")
            (root / ".gitignore").write_text("!/.worktrees/\n", encoding="utf-8")
            _refused(partial(worktree.create, root, "negated-lane", base), ".gitignore")
            ensure(not (root / ".worktrees" / "negated-lane").exists(),
                   "a negated checkout rule cannot allocate a checkout")


def _nested_ignore_source() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        parent = root / ("native parent" if sys.platform == "win32" else "native\nparent")
        parent.mkdir()
        (parent / ".gitignore").write_text("/nested child/\n", encoding="utf-8")
        native = parent / "nested child"
        _git(root, "worktree", "add", "--detach", str(native), base)
        worktree.verify(root, native, base, exact=True)


def _native_ancestor_isolation() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        native = root / "native-child"
        _git(root, "worktree", "add", "--detach", str(native), base)
        _refused(lambda: worktree.verify(root, native, base), "must ignore /native-child/")
        (root / ".gitignore").write_text("/.worktrees/\n/native-child/\n", encoding="utf-8")
        worktree.verify(root, native, base, exact=True)
        nested = native / "inner-child"
        _git(root, "worktree", "add", "--detach", str(nested), base)
        _refused(lambda: worktree.verify(root, nested, base), "must ignore /inner-child/")
        (native / ".gitignore").write_text("/.worktrees/\n/inner-child/\n", encoding="utf-8")
        worktree.verify(root, nested, base, exact=True)
        blob = _git(root, "rev-parse", "HEAD:README.md")
        _git(native, "update-index", "--add", "--cacheinfo", f"100644,{blob},inner-child/README.md")
        _refused(lambda: worktree.verify(root, nested, base), "tracks entries")


def _tracked_destination() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        blob = _git(root, "rev-parse", "HEAD:README.md")
        _git(root, "update-index", "--add", "--cacheinfo", f"100644,{blob},.worktrees/staged-lane/README.md")
        _refused(lambda: worktree.create(root, "staged-lane", base), "tracks entries")
        ensure(not (root / ".worktrees").exists(), "staged missing contents refuse before creating directories")
        ensure(not _git(root, "branch", "--list", "work/staged-lane"), "staged contents cannot allocate a branch")
        worktree.create(root, "other-lane", base)
        path = root / ".worktrees" / "other-lane"
        _git(root, "update-index", "--add", "--cacheinfo", f"160000,{base},.worktrees/other-lane")
        _refused(lambda: worktree.verify(root, path, base), "tracks entries")


def _git_dir_override() -> None:
    with sandbox_tree(FILES) as root, sandbox_tree(FILES) as foreign:
        base = _commit(root)
        _commit(foreign, "different repository HEAD")
        created = worktree.create(root, "override-lane", base)
        path = Path(str(created["path"]))
        _commit(path, "different worker HEAD")
        before = [_git(where, "show-ref") for where in (root, foreign)]
        script = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
                  "import gitfanout_bootstrap; gitfanout_bootstrap.activate(offline=True); "
                  "from vos.cli.worktree import worktree; worktree.find_root = lambda: Path(sys.argv[2]); "
                  "raise SystemExit(worktree.main(sys.argv[3:]))")
        for args in (["create", "blocked-lane", "--base", "HEAD"],
                     ["verify", str(path), "--base", base, "--exact"]):
            done = subprocess.run([sys.executable, "-c", script, str(TOOLS), str(root), *args],
                                  cwd=root, env={**os.environ, "VOS_GIT_DIR": str(foreign / ".git")},
                                  capture_output=True, text=True, check=False, timeout=60)
            ensure(done.returncode == 1 and "unset VOS_GIT_DIR" in done.stderr,
                   "an administrative override must fail with guidance before interpreting any checkout")
        ensure(before == [_git(where, "show-ref") for where in (root, foreign)],
               "override refusal preserves both repositories' refs")
        ensure(not (root / ".worktrees" / "blocked-lane").exists(), "override cannot allocate a checkout")


def _relative_links() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        worktree.create(root, "relative-lane", base)
        path = root / ".worktrees" / "relative-lane"
        forward = (path / ".git").read_text(encoding="utf-8").removeprefix("gitdir: ").strip()
        ensure(not Path(forward).is_absolute() and not PureWindowsPath(forward).is_absolute(),
               "new .git pointer must be relative across Windows and WSL")
        admin = (path / forward).resolve()
        backward = (admin / "gitdir").read_text(encoding="utf-8").strip()
        ensure(not Path(backward).is_absolute() and not PureWindowsPath(backward).is_absolute(),
               "new administrative backlink must also be relative")
        ensure((admin / backward).resolve() == path / ".git", "relative backlink locates its own checkout")
        records = worktree.registered(root)
        records[-1] = worktree.Worktree(str(path), base, "work/relative-lane", prunable=True)
        with patch.object(worktree, "registered", return_value=records):
            worktree.verify(root, path, base, branch="work/relative-lane", exact=True)


def _wrong_backlink() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        worktree.create(root, "first-backlink", base)
        worktree.create(root, "second-backlink", base)
        first = root / ".worktrees" / "first-backlink"
        second = root / ".worktrees" / "second-backlink"
        admin = _git(first, "rev-parse", "--absolute-git-dir")
        (Path(admin) / "gitdir").write_text(f"{(second / '.git').as_posix()}\n", encoding="utf-8")
        _refused(lambda: worktree.verify(root, first, base), "not an available dedicated worktree")


def _legacy_windows_paths() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-legacy-path-") as td:
        root = Path(td).resolve()
        admin = root / ".git" / "worktrees" / "legacy-lane"
        admin.mkdir(parents=True)
        pointer = admin / "gitdir"
        pointer.write_text("C:/legacy/lane/.git\n", encoding="utf-8")
        malformed = admin / "C:" / "legacy" / "lane"
        translated = root / "actual-lane"
        with patch.object(worktree, "_windows_path", return_value=translated) as bridge:
            ensure(worktree._path(str(malformed)) == translated, "backlink corroborates Windows suffix")
            bridge.assert_called_once_with("C:/legacy/lane")
        pointer.write_text("C:/different/lane/.git\n", encoding="utf-8")
        with patch.object(worktree, "_windows_path") as bridge:
            ensure(worktree._path(str(malformed)) == malformed, "uncorroborated suffix stays native")
            bridge.assert_not_called()
        malformed.mkdir(parents=True)
        pointer.write_text("C:/legacy/lane/.git\n", encoding="utf-8")
        with patch.object(worktree, "_windows_path") as bridge:
            ensure(worktree._path(str(malformed)) == malformed, "existing colon-containing native path wins")
            bridge.assert_not_called()


def _portable_names() -> None:
    with sandbox_tree(FILES) as root:
        base = _commit(root)
        for name in ("../escape", "nested/lane", "with\\separator", "CON", "con", "aux",
                     "lpt1", "com9", "MixedCase", "-option", "dot.", "white space", "x" * 81):
            _refused(lambda name=name: worktree.create(root, name, base), "lane must")
        for branch in ("work/con", "work/COM¹.txt", "work/conout$/nested", "work/invalid./sub"):
            _refused(lambda branch=branch: worktree.create(root, "valid-lane", base, branch=branch),
                     "Windows-reserved")
        _refused(lambda: worktree.create(root, "valid-lane", "--all"), "--base")
        ensure(not (root / ".worktrees").exists(), "bad names cannot write a worktree root")


def _native_and_progressed() -> None:
    with sandbox_tree(FILES) as root, tempfile.TemporaryDirectory(prefix="vos-native-") as td:
        base = _commit(root)
        native = Path(td).resolve() / "native checkout"
        _git(root, "worktree", "add", "--detach", str(native), base)
        verified = worktree.verify(root, native, base, exact=True)
        ensure(verified["branch"] is None, "an assigned detached application worktree is valid")
        next_head = _commit(native, "native progress")
        advanced = worktree.verify(root, native, base)
        ensure(advanced["head"] == next_head and advanced["exact_base"] is False,
               "progressed worktrees report HEAD and ancestor-only base evidence")
        _refused(lambda: worktree.verify(root, native, base, exact=True), "expected exact base")
        _refused(lambda: worktree.verify(root, native, base, branch="work/expected"),
                 "expected branch")
        _refused(lambda: worktree.verify(root, root, base), "dedicated worktree")
        _refused(lambda: worktree.verify(root, Path("relative"), base), "absolute")
        unrelated = _commit(root, "unrelated primary progress")
        _refused(lambda: worktree.verify(root, native, unrelated), "merge-base")


def _foreign_repository() -> None:
    with sandbox_tree(FILES) as root, sandbox_tree(FILES) as foreign:
        base = _commit(root)
        _commit(foreign)
        _refused(lambda: worktree.verify(root, foreign, base), "dedicated worktree")


def _replaced_registration() -> None:
    with sandbox_tree(FILES) as root, sandbox_tree(FILES) as foreign:
        base = _commit(root)
        _commit(foreign)
        worktree.create(root, "replaced-lane", base)
        path = root / ".worktrees" / "replaced-lane"
        pointer = path / ".git"
        # Git hides this file on Windows; reopen it without CREATE_ALWAYS.
        with pointer.open("r+b") as handle:
            handle.write(f"gitdir: {(foreign / '.git').as_posix()}\n".encode())
            handle.truncate()
        _refused(lambda: worktree.verify(root, path, base), "different repository")


def _symlink() -> None:
    with sandbox_tree(FILES) as root, tempfile.TemporaryDirectory(prefix="vos-outside-") as td:
        base = _commit(root)
        outside = Path(td).resolve()
        link = root / ".worktrees"
        link.symlink_to(outside, target_is_directory=True)
        _refused(lambda: worktree.create(root, "safe-lane", base), "must not redirect")
        ensure(not list(outside.iterdir()), "a symlink cannot write outside the primary")
        link.unlink()
        link.mkdir()
        target = link / "safe-lane"
        target.symlink_to(outside / "missing", target_is_directory=True)
        _refused(lambda: worktree.create(root, "safe-lane", base), "path already exists")
        target.unlink()


def _junction() -> None:
    with sandbox_tree(FILES) as root, tempfile.TemporaryDirectory(prefix="vos-outside-") as td:
        base = _commit(root)
        outside = Path(td).resolve()
        link = root / ".worktrees"
        done = subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                              capture_output=True, check=False, timeout=30)
        ensure(done.returncode == 0, f"junction fixture failed: {done.stderr!r}")
        try:
            _refused(lambda: worktree.create(root, "safe-lane", base), "must not redirect")
            ensure(not list(outside.iterdir()), "a junction cannot write outside the primary")
        finally:
            link.rmdir()


def _cli_json() -> None:
    with sandbox_tree(FILES) as root, patch.object(worktree, "find_root", return_value=root):
        base = _commit(root)
        output = io.StringIO()
        with redirect_stdout(output):
            ensure(worktree.main(["create", "json-lane", "--base", base, "--json"]) == 0,
                   "create CLI succeeds")
        created = json.loads(output.getvalue())
        output = io.StringIO()
        with redirect_stdout(output):
            ensure(worktree.main(["verify", created["path"], "--base", base,
                                  "--exact", "--json"]) == 0, "verify CLI succeeds")
        ensure(json.loads(output.getvalue()) == created, "verify JSON agrees with creation")
        output = io.StringIO()
        with redirect_stdout(output):
            ensure(worktree.main(["list", "--json"]) == 0, "list CLI succeeds")
        listed = json.loads(output.getvalue())
        ensure(listed["primary"] == str(root) and listed["root"] == str(root / ".worktrees"),
               "list exposes absolute primary and default worktree root")
        ensure(len(listed["worktrees"]) == 2, "list includes both primary and worker")
        with redirect_stderr(io.StringIO()):
            ensure(worktree.main(["create", "json-lane", "--base", base]) == 1,
                   "a refused CLI action exits one")


def _cli_explicit_repo() -> None:
    with sandbox_tree(FILES) as default, sandbox_tree(FILES) as contained, \
            patch.object(worktree, "find_root", return_value=default) as discover:
        _commit(default, "default checkout")
        base = _commit(contained, "contained checkout")
        output = io.StringIO()
        with redirect_stdout(output):
            ensure(worktree.main(["create", "contained-lane", "--repo", str(contained),
                                  "--base", "HEAD", "--json"]) == 0, "explicit create succeeds")
        created = json.loads(output.getvalue())
        ensure(created["base"] == base
               and created["path"] == str(contained / ".worktrees" / "contained-lane"),
               "both the symbolic revision and lane destination belong to the requested repository")
        output = io.StringIO()
        with redirect_stdout(output):
            ensure(worktree.main(["verify", created["path"], "--repo", str(contained),
                                  "--base", base, "--exact", "--json"]) == 0,
                   "explicit verify succeeds")
        ensure(json.loads(output.getvalue()) == created, "explicit verification preserves identity")
        output = io.StringIO()
        with redirect_stdout(output):
            ensure(worktree.main(["list", "--repo", created["path"], "--json"]) == 0,
                   "listing from the contained lane succeeds")
        ensure(json.loads(output.getvalue())["primary"] == str(contained),
               "explicit linked checkout resolves its own primary")
        with redirect_stderr(io.StringIO()):
            ensure(worktree.main(["create", "missing-lane", "--repo", str(contained / "missing"),
                                  "--base", "HEAD"]) == 1,
                   "a missing explicit repository refuses without falling back")
        discover.assert_not_called()
        ensure(not (default / ".worktrees").exists(), "default checkout receives no lane")
        ensure(not _git(default, "status", "--porcelain"), "default checkout stays clean")


def _create_many_and_refusals() -> None:
    with sandbox_tree(FILES) as root, patch.object(worktree, "find_root", return_value=root):
        base = _commit(root)
        batch = worktree.create_many(root, ["batch-a", "batch-b"], base)
        ensure(len(batch) == 2
               and [item["branch"] for item in batch] == ["work/batch-a", "work/batch-b"]
               and [item["lane"] for item in batch] == ["batch-a", "batch-b"]
               and all(item["exact_base"] is True for item in batch),
               f"create_many creates every lane at exact base: {batch}")
        output = io.StringIO()
        with redirect_stdout(output):
            ensure(worktree.main(["create", "batch-c", "batch-d", "--base", "HEAD", "--json"]) == 0,
                   "CLI batch create succeeds")
        cli_batch = json.loads(output.getvalue())
        ensure(isinstance(cli_batch, list) and len(cli_batch) == 2
               and [item["lane"] for item in cli_batch] == ["batch-c", "batch-d"],
               f"CLI multi-lane JSON returns an array of lane records: {cli_batch}")
        _refused(lambda: worktree.create_many(root, ["dup-lane", "dup-lane"], base), "duplicate")
        _refused(lambda: worktree.create_many(root, ["atomic-one", "CON"], base), "lane must")
        _refused(lambda: worktree.create_many(root, ["atomic-one", "batch-a"], base),
                 "already exists")
        _git(root, "branch", "work/taken-branch")
        _refused(lambda: worktree.create_many(root, ["atomic-one", "taken-branch"], base),
                 "branch already exists")
        ensure(not (root / ".worktrees" / "atomic-one").exists()
               and not _git(root, "branch", "--list", "work/atomic-one"),
               "failed pre-validation leaves zero partial worktrees or branches")
        err = io.StringIO()
        with redirect_stderr(err):
            ensure(worktree.main(["create", "batch-e", "batch-f", "--base", "HEAD",
                                  "--branch", "work/custom"]) == 1,
                   "CLI refuses --branch for multiple lanes")
        ensure("--branch applies to a single lane" in err.getvalue(), err.getvalue())


def cases() -> list[Case]:
    return [Case("create-and-nested", _create_and_nested), Case("freshness", _freshness),
            Case("create-many-and-refusals", _create_many_and_refusals),
            Case("stale-registration", _stale_registration), Case("ignore-required", _ignore_required),
            Case("checkout-ignore-required", _checkout_ignore_required),
            Case("nested-ignore-source", _nested_ignore_source),
            Case("native-ancestor-isolation", _native_ancestor_isolation),
            Case("tracked-destination", _tracked_destination), Case("git-dir-override", _git_dir_override),
            Case("relative-links", _relative_links), Case("wrong-backlink", _wrong_backlink),
            Case("legacy-windows-paths", _legacy_windows_paths, lane="guest"),
            Case("portable-names", _portable_names), Case("native-and-progressed", _native_and_progressed),
            Case("foreign-repository", _foreign_repository),
            Case("replaced-registration", _replaced_registration),
            Case("symlink", _symlink, lane="guest"),
            Case("junction", _junction, lane="host"), Case("cli-json", _cli_json),
            Case("cli-explicit-repo", _cli_explicit_repo)]
