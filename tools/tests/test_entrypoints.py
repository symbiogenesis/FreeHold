# SPDX-License-Identifier: Apache-2.0
"""The host entry points, run twice each over the live tree: identical or lying.

Goal 1's read-only half. Every tool here claims to only read the checkout, and a
claim like that is proven by running the tool twice and comparing everything it
answered: a byte of difference means a timestamp, an unordered set, or a write that
fed back. The module brackets all of it with `git status --porcelain` taken before
its first case and after its last, held identical rather than empty, because the
suite may run on a tree with untracked work in flight and the proof owed is that
these runs added none of it. `__pycache__` never appears in either capture: the
repository ignores it, which is why an interpreter warming its caches does not
break the bracket.

The doubled runs read the live documents, so nothing here asserts on their
content, only on agreement between the two runs and on the exit code's meaning.
"""

import json
import os
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from tests.harness import TOOLS, Case, ensure
from vos import pyversion, toolenv

_ROOT = TOOLS.parent


def _locked_bootstrap() -> None:
    for platform in ("win32", "linux"):
        launch = Mock(return_value=SimpleNamespace(returncode=7))
        with patch.object(toolenv, "sys", SimpleNamespace(
                platform=platform, prefix="other", executable="python")), \
                patch.object(toolenv, "shutil", SimpleNamespace(which=lambda _: "uv")), \
                patch.object(toolenv, "os", SimpleNamespace(environ={
                    "VIRTUAL_ENV": "foreign", "UV_PROJECT_ENVIRONMENT": "foreign"})), \
                patch.object(toolenv, "subprocess", SimpleNamespace(run=launch)):
            ensure(toolenv.bootstrap(_ROOT, ["check", "--fix"]) == 7,
                   "bootstrap must preserve the command's exit code")
            argv = launch.call_args.args[0]
            ensure(
                "--locked" in argv and "--exact" in argv and "--python" not in argv,
                "bootstrap enforces the lock and lets the project select Python",
            )
            ensure(argv[-2:] == ["check", "--fix"], "arguments must survive verbatim")
            ensure(argv[argv.index("--project") + 1] == str(TOOLS),
                   "bootstrap must select the tools project")
            ensure(argv[-3] == str(TOOLS / "run.py"),
                   "the entry point must stay rooted at the repository's tools directory")
            environment = launch.call_args.kwargs["env"]
            ensure(environment["UV_PROJECT_ENVIRONMENT"] == str(
                toolenv.environment(_ROOT, platform)), "the environment is OS-specific")
            ensure("VIRTUAL_ENV" not in environment, "ambient activation must not win")


def _settled_children_do_not_sync() -> None:
    token = toolenv.identity(_ROOT, toolenv.environment(_ROOT, sys.platform))
    launch = Mock()
    with patch.object(toolenv, "sys", SimpleNamespace(
            platform=sys.platform, prefix=str(toolenv.environment(_ROOT, sys.platform)))), \
            patch.object(toolenv, "os", SimpleNamespace(environ={toolenv.READY: token})), \
            patch.object(toolenv, "subprocess", SimpleNamespace(run=launch)):
        ensure(toolenv.bootstrap(_ROOT, ["check"]) is None,
               "a child in the settled environment dispatches directly")
        launch.assert_not_called()
    ensure(toolenv.environment(_ROOT, "win32") != toolenv.environment(_ROOT, "linux"),
           "Windows and WSL must never share a virtual environment")


def _wsl_environments_follow_native_lanes() -> None:
    # Resolve fixture paths to match environment()'s filesystem probes, including
    # when TEMP uses an alias, junction or short name. A path mismatch in the stub
    # would select the native-Linux branch instead of WSL.
    with tempfile.TemporaryDirectory(prefix="vos-bootstrap-layout-") as temporary:
        root = Path(temporary).resolve() / "source"
        root.mkdir()
        (root / ".git").write_text("gitdir: C:/repo/.git/worktrees/python-a\n", encoding="utf-8")
        native = Path("/root/build/venv-layout-fixture").resolve()
        checkout = root.resolve()
        with patch.dict(os.environ, {"VOS_BUILD_ROOT": str(native)}, clear=True), \
                patch.object(toolenv.env, "filesystem", side_effect=lambda path:
                             "9p" if path == checkout else "ext4"):
            ensure(toolenv.environment(root, "linux") == native / "lane-python-a" / "venv-linux",
                   "WSL bootstrap must keep its environment in the Git-derived native lane")
            ensure(toolenv.environment(root, "linux", development=True)
                   == native / "lane-python-a" / "venv-linux-dev",
                   "development tools use a separate environment on the same native filesystem")
            ensure(toolenv.environment(root, "win32") == root / "out" / "venv-win32",
                   "Windows bootstrap must remain on the host filesystem")
            (root / ".git").write_text("gitdir: C:/repo/.git/worktrees/python-b\n", encoding="utf-8")
            ensure(toolenv.environment(root, "linux") == native / "lane-python-b" / "venv-linux",
                   "linked worktrees cannot share a guest environment")
            with patch.dict(os.environ, {"VOS_BUILD_ROOT": str(root)}):
                try:
                    toolenv.environment(root, "linux")
                except ValueError:
                    pass
                else:
                    raise AssertionError("bootstrap accepted a guest output inside the checkout")
        with patch.object(toolenv.env, "filesystem", return_value="ext4"):
            ensure(toolenv.environment(root, "linux") == root / "out" / "venv-linux",
                   "native Linux checkout and CI retain their local environment")


def _wsl_bootstrap_isolates_pycache() -> None:
    """WSL reading a Windows checkout routes guest bytecode onto the native lane."""
    run_spec = Path(TOOLS / "run.py")
    ensure('"-B"' in run_spec.read_text(encoding="utf-8"),
           "tools/run.py WSL invocation must pass -B before toolenv bootstrap")
    with tempfile.TemporaryDirectory(prefix="vos-pycache-layout-") as temporary:
        root = Path(temporary).resolve() / "source"
        root.mkdir()
        (root / "tools").mkdir()
        (root / "tools" / "pyproject.toml").write_text(
            (_ROOT / pyversion.PROJECT).read_text(encoding="utf-8"), encoding="utf-8")
        (root / "tools" / "uv.lock").write_text("lock", encoding="utf-8")
        (root / ".git").write_text("gitdir: C:/repo/.git/worktrees/pyc-lane\n", encoding="utf-8")
        native = Path("/root/build/pycache-fixture").resolve()
        expected_env = native / "lane-pyc-lane" / "venv-linux"
        expected_pyc = str(native / "lane-pyc-lane" / "pycache")
        launch = Mock(return_value=SimpleNamespace(returncode=0))
        with (patch.dict(os.environ, {"VOS_BUILD_ROOT": str(native)}, clear=True),
              patch.object(toolenv.env, "filesystem", side_effect=lambda p:
                           "9p" if p == root else "ext4"),
              patch.object(toolenv, "sys", SimpleNamespace(
                  platform="linux", prefix="other", executable="python")),
              patch.object(toolenv, "shutil", SimpleNamespace(which=lambda _: "uv")),
              patch.object(toolenv, "subprocess", SimpleNamespace(run=launch))):
            ensure(toolenv.bootstrap(root, ["model", "lane"]) == 0,
                   "guest bootstrap over 9p must succeed")
            env_passed = launch.call_args.kwargs["env"]
            ensure(env_passed["UV_PROJECT_ENVIRONMENT"] == str(expected_env)
                   and env_passed.get("PYTHONPYCACHEPREFIX") == expected_pyc,
                   f"WSL over 9p must set PYTHONPYCACHEPREFIX={expected_pyc!r}, got {env_passed!r}")

        launch.reset_mock()
        with (patch.dict(os.environ, {"VOS_BUILD_ROOT": str(native),
                                      "PYTHONPYCACHEPREFIX": "/custom/pyc"}, clear=True),
              patch.object(toolenv.env, "filesystem", side_effect=lambda p:
                           "9p" if p == root else "ext4"),
              patch.object(toolenv, "sys", SimpleNamespace(
                  platform="linux", prefix="other", executable="python")),
              patch.object(toolenv, "shutil", SimpleNamespace(which=lambda _: "uv")),
              patch.object(toolenv, "subprocess", SimpleNamespace(run=launch))):
            ensure(toolenv.bootstrap(root, ["model", "lane"]) == 0,
                   "guest bootstrap with explicit PYTHONPYCACHEPREFIX must succeed")
            ensure(launch.call_args.kwargs["env"].get("PYTHONPYCACHEPREFIX") == "/custom/pyc",
                   "caller-supplied PYTHONPYCACHEPREFIX must be preserved")

        for platform, fs_kind in (("win32", "ntfs"), ("linux", "ext4")):
            launch.reset_mock()
            with (patch.dict(os.environ, {"VOS_BUILD_ROOT": str(native)}, clear=True),
                  patch.object(toolenv.env, "filesystem", return_value=fs_kind),
                  patch.object(toolenv, "sys", SimpleNamespace(
                      platform=platform, prefix="other", executable="python")),
                  patch.object(toolenv, "shutil", SimpleNamespace(which=lambda _: "uv")),
                  patch.object(toolenv, "subprocess", SimpleNamespace(run=launch))):
                ensure(toolenv.bootstrap(root, ["check"]) == 0,
                       f"bootstrap on {platform}/{fs_kind} must succeed")
                ensure("PYTHONPYCACHEPREFIX" not in launch.call_args.kwargs["env"],
                       f"bootstrap on {platform}/{fs_kind} must not inject PYTHONPYCACHEPREFIX")


def _filesystem_probes_take_resolved_paths() -> None:
    """Which side of the OS boundary a path is on is decided against the kernel's own
    mount table, which is keyed on real paths, so every probe is handed one.

    The contract the fixture above depends on, held here rather than assumed there. It
    is stated over a root that arrives unnormalized on purpose: a detour through `..`,
    which `Path` keeps and `resolve` collapses on either OS. So the case decides the
    same thing on a machine whose temporary directory is already its own real path and
    on one whose is not, where a probe compared against whatever spelling the caller
    used would pass on the first machine and fail on the second.
    """
    with tempfile.TemporaryDirectory(prefix="vos-bootstrap-probe-") as temporary:
        root = Path(temporary).resolve() / "source"
        root.mkdir()
        (root / ".git").write_text("gitdir: C:/repo/.git/worktrees/probe\n", encoding="utf-8")
        detour = root.parent / root.name / ".." / root.name
        ensure(detour != root and detour.resolve() == root,
               f"the fixture must arrive unnormalized to decide anything, got {detour}")
        native = Path("/root/build/venv-probe-fixture").resolve()
        probed: list[Path] = []

        def record(path: Path | str) -> str:
            # the checkout first and its lane second, which is the order `environment`
            # asks in: cross-OS for the first sends it looking for a native lane
            probed.append(Path(path))
            return "9p" if len(probed) == 1 else "ext4"

        with patch.dict(os.environ, {"VOS_BUILD_ROOT": str(native)}, clear=True), \
                patch.object(toolenv.env, "filesystem", side_effect=record):
            ensure(toolenv.environment(detour, "linux")
                   == native / "lane-probe" / "venv-linux",
                   "an unnormalized checkout must reach the same native lane")
        ensure(len(probed) == 2,
               f"the guest branch probes the checkout and then its lane, got {probed!r}")
        unresolved = [str(p) for p in probed if p != p.resolve()]
        ensure(not unresolved,
               f"every filesystem probe must be handed a resolved path, got {unresolved!r}")


def _bootstrap_prerequisites() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-bootstrap-") as temporary:
        root = Path(temporary)
        project = root / "tools"
        project.mkdir()
        (project / "pyproject.toml").write_text(
            (_ROOT / pyversion.PROJECT).read_text(encoding="utf-8"), encoding="utf-8")
        (project / "uv.lock").write_text("initial", encoding="utf-8")
        target = toolenv.environment(root, sys.platform)
        token = toolenv.identity(root, target)
        # A file left at the old location must neither select dependencies nor
        # hide the loss of the tools project's lockfile.
        for name in ("pyproject.toml", "uv.lock"):
            (root / name).write_text("unrelated root metadata", encoding="utf-8")
        ensure(toolenv.identity(root, target) == token,
               "only the tools project's files determine environment freshness")
        launch = Mock(return_value=SimpleNamespace(returncode=7))
        errors = StringIO()
        with patch.object(toolenv, "sys", SimpleNamespace(
                platform=sys.platform, prefix=str(toolenv.environment(root, sys.platform)),
                stderr=errors)), \
                patch.object(toolenv, "os", SimpleNamespace(environ={toolenv.READY: token})), \
                patch.object(toolenv, "shutil", SimpleNamespace(which=lambda _: "uv")), \
                patch.object(toolenv, "subprocess", SimpleNamespace(run=launch)):
            ensure(toolenv.bootstrap(root, ["check"]) is None,
                   "unchanged setup state permits direct dispatch")
            (project / "uv.lock").write_text("changed", encoding="utf-8")
            ensure(toolenv.bootstrap(root, ["check"]) == 7,
                   "a changed lock must synchronize even inside the environment")
            launch.assert_called_once()
            launch.reset_mock()
            (project / "uv.lock").unlink()
            ensure(toolenv.bootstrap(root, ["check"]) == 1,
                   "a missing tools lock must refuse dispatch despite a root lockfile")
            launch.assert_not_called()
            (project / "uv.lock").write_text("changed", encoding="utf-8")
            with patch.object(toolenv, "shutil", SimpleNamespace(which=lambda _: None)):
                ensure(toolenv.bootstrap(root, ["check"]) == 1,
                       "missing uv must refuse dispatch")
            launch.assert_not_called()
            launch.side_effect = OSError("cannot launch")
            ensure(toolenv.bootstrap(root, ["check"]) == 1,
                   "an OS launch error must be a reported failure")
            ensure("could not be started" in errors.getvalue(),
                   "the launch failure must include an actionable diagnostic")


def _bootstrap_requires_project_interpreter() -> None:
    expected = pyversion.pinned_version(_ROOT)
    major, minor, micro = map(int, expected.split("."))
    for version in ((major, minor, micro + 1), (major, minor - 1, 1), (major, minor + 1, 0)):
        errors = StringIO()
        with patch.object(pyversion.sys, "version_info", (*version, "final", 0)), \
                patch.object(toolenv.sys, "stderr", errors), \
                patch.object(toolenv, "environment") as environment, \
                patch.object(toolenv.subprocess, "run") as launch:
            ensure(toolenv.bootstrap(_ROOT, ["check"]) == 1,
                   "a different Python release must refuse before environment setup")
            environment.assert_not_called()
            launch.assert_not_called()
        ensure(f"Python {expected}" in errors.getvalue()
               and "found " + ".".join(map(str, version)) in errors.getvalue(),
               "the refusal must name the manifest's version and the running version")


def _entrypoints_check_version_before_tool_imports() -> None:
    probe = (
        "import runpy, sys\n"
        "from unittest.mock import patch\n"
        "with patch.object(sys, 'version_info', (3, 12, 9, 'final', 0)):\n"
        "    runpy.run_path(sys.argv[1], run_name='__main__')\n"
    )
    for name in ("run.py", "check.py", "ci/bootstrap_guest.py"):
        result = subprocess.run([sys.executable, "-c", probe, str(TOOLS / name)],
                                cwd=_ROOT, capture_output=True, encoding="utf-8",
                                check=False, timeout=30)
        ensure(result.returncode == 1 and "found 3.12.9" in result.stderr
               and f"Python {pyversion.pinned_version(_ROOT)}" in result.stderr
               and "Traceback" not in result.stderr,
               f"{name} must refuse the wrong Python before importing tool dependencies: "
               f"{result.stdout!r} {result.stderr!r}")


def _run(*argv: str, env: dict[str, str] | None = None) -> tuple[int, str, str]:
    done = subprocess.run(list(argv), capture_output=True, encoding="utf-8",
                          errors="replace", check=False, timeout=300, cwd=_ROOT,
                          env=env)
    return done.returncode, done.stdout, done.stderr


def _twice_identical(command: str, *args: str,
                     env: dict[str, str] | None = None) -> tuple[int, str, str]:
    """Run one command twice and hold every observable equal, handing back the
    verdict. Launched through the one entry point, which is how a caller runs it."""
    first = _run(sys.executable, str(TOOLS / "run.py"), command, *args, env=env)
    second = _run(sys.executable, str(TOOLS / "run.py"), command, *args, env=env)
    ensure(first == second,
           f"{command} answered differently on its second run:\n"
           f"first:  {first!r}\nsecond: {second!r}")
    return first


@dataclass
class _Flow:
    porcelain: str | None = None


_FLOW = _Flow()


def _status() -> str:
    code, out, err = _run("git", "-C", str(_ROOT), "status", "--porcelain")
    ensure(code == 0, f"git status failed: {err!r}")
    return out


def _tree_status_before() -> None:
    _FLOW.porcelain = _status()


def _coread_list_twice() -> None:
    code, out, _ = _twice_identical("coread")
    ensure(code == 0, f"list mode is a worklist and exits 0 either way, got {code}")
    ensure("pair" in out, f"the worklist names its pairs, got {out!r}")


def _unicode_pipe_twice() -> None:
    environment = os.environ.copy()
    environment["PYTHONIOENCODING"] = "cp1252"
    code, out, err = _twice_identical(
        "coread", "--show", "R-05-158", env=environment)
    ensure(code == 0, f"redirected Unicode output failed: {err!r}")
    ensure("⊑" in out, f"the UTF-8 refinement symbol did not survive: {out!r}")


def _blast_radius_twice() -> None:
    code, out, _ = _twice_identical("blast")
    ensure(code == 0, f"bare mode on the live record exits 0, got {code}: {out!r}")
    ensure(out.startswith("the Vocabulary record's Prop fields and their consumers:"),
           f"bare mode prints the consumers map, got {out!r}")


def _typecheck_twice() -> None:
    code, out, _ = _twice_identical("typecheck")
    ensure(code == 0, f"the tools hold to their own discipline, got {code}: {out!r}")


def _assessment_commands_twice() -> None:
    for command, arguments in (("revocation", ()), ("witness", ("qualify",)),
                               ("session-binding", ())):
        code, out, err = _twice_identical(command, *arguments, "--json")
        ensure(code == 0, f"{command} qualification failed: {out!r} {err!r}")
        ensure(isinstance(json.loads(out), dict),
               f"{command} must return a structured qualification report")


def _check_twice() -> None:
    code, out, _ = _twice_identical("check")
    ensure(code == 0, f"the live tree checks clean, got {code}: {out!r}")
    ensure("every derived fact agrees with its artifact." in out,
           f"a clean run closes on its one sentence, got {out[-400:]!r}")


def _direct_check_unicode_twice() -> None:
    environment = os.environ.copy()
    environment["PYTHONIOENCODING"] = "cp1252"
    argv = (sys.executable, str(TOOLS / "check.py"))
    first = _run(*argv, env=environment)
    second = _run(*argv, env=environment)
    ensure(first == second,
        "the direct checker answered differently on its second redirected run:\n"
        f"first:  {first!r}\nsecond: {second!r}")
    code, out, err = first
    ensure(code == 0, f"redirected direct-checker output failed: {err!r}")
    ensure("\ufffd" not in out + err,
        f"the direct checker's UTF-8 output did not survive: {out!r} {err!r}")


def _tree_status_after() -> None:
    ensure(_FLOW.porcelain is not None,
           "the before-case did not run, so there is nothing to hold the tree against")
    after = _status()
    ensure(after == _FLOW.porcelain,
           f"the doubled runs changed the tree:\nbefore: {_FLOW.porcelain!r}\n"
           f"after:  {after!r}")


def cases() -> list[Case]:
    # the first case captures the tree's state and the last holds the tree to it, so
    # everything between must leave no trace; `check.py` doubles past the ~2s mark
    # and rides in the slow set, which leaves the bracket and two doubled tools in
    # the fast one. The quarantined instruments' own doubled runs went with them and
    # are bracketed the same way by the quarantine's own gate.
    return [
        Case("locked-bootstrap", _locked_bootstrap),
        Case("settled-children-do-not-sync", _settled_children_do_not_sync),
        Case("wsl-environments-follow-native-lanes", _wsl_environments_follow_native_lanes),
        Case("wsl-bootstrap-isolates-pycache", _wsl_bootstrap_isolates_pycache),
        Case("filesystem-probes-take-resolved-paths", _filesystem_probes_take_resolved_paths),
        Case("bootstrap-prerequisites", _bootstrap_prerequisites),
        Case("bootstrap-requires-project-interpreter", _bootstrap_requires_project_interpreter),
        Case("entrypoints-check-version-first", _entrypoints_check_version_before_tool_imports),
        Case("tree-status-before", _tree_status_before, lane="host"),
        Case("coread-list-twice", _coread_list_twice, lane="host"),
        Case("unicode-pipe-twice", _unicode_pipe_twice, lane="host"),
        Case("blast-radius-twice", _blast_radius_twice, lane="host"),
        Case("typecheck-twice", _typecheck_twice, lane="host"),
        Case("assessment-commands-twice", _assessment_commands_twice, lane="host"),
        Case("check-twice", _check_twice, slow=True, lane="host"),
           Case("direct-check-unicode-twice", _direct_check_unicode_twice,
               slow=True, lane="host"),
        Case("tree-status-after", _tree_status_after, lane="host"),
    ]
