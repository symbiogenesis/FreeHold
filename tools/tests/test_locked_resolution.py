# SPDX-License-Identifier: Apache-2.0
"""The locked resolver refuses stale input before running a tool command."""

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import run
from tests.harness import TOOLS, Case, ensure
from vos import toolenv


def _locked_resolution() -> None:
    uv = shutil.which("uv")
    ensure(uv is not None, "the public tool bootstrap requires uv")
    with tempfile.TemporaryDirectory(prefix="vos-locked-resolution-") as directory:
        root = Path(directory)
        project = root / "pyproject.toml"
        major, minor, micro = sys.version_info[:3]
        declaration = ('[project]\nname = "vos-lock-fixture"\nversion = "0"\n'
                       f'requires-python = "=={major}.{minor}.{micro}"\n'
                       '[tool.uv]\npackage = false\npython-downloads = "never"\n')
        project.write_text(declaration, encoding="utf-8")
        environment = {**os.environ, "UV_PROJECT_ENVIRONMENT": str(root / "venv")}
        environment.pop("VIRTUAL_ENV", None)
        command = [str(uv), "run", "--project", str(root), "--offline", "--exact",
                   "--no-python-downloads", "--python", sys.executable, "python", "-c",
                   "from pathlib import Path; Path('dispatched').write_text('yes')"]
        first = subprocess.run(command, cwd=root, env=environment, capture_output=True,
                               text=True, check=False, timeout=30)
        ensure(first.returncode == 0 and (root / "dispatched").is_file(),
               f"a coherent fixture must dispatch: {first.stderr}")
        locked = (root / "uv.lock").read_bytes()
        (root / "dispatched").unlink()
        project.write_text(declaration.replace('version = "0"', 'version = "1"'),
                           encoding="utf-8")
        stale = subprocess.run([*command[:2], "--locked", *command[2:]], cwd=root,
                               env=environment, capture_output=True, text=True,
                               check=False, timeout=30)
        ensure(stale.returncode != 0 and "lockfile" in stale.stderr.lower(),
               f"uv must refuse the stale lock: {stale.stderr}")
        ensure(not (root / "dispatched").exists(), "stale input reached command dispatch")
        ensure((root / "uv.lock").read_bytes() == locked,
               "locked validation must not repair dependency decisions")


def _exact_checker_pins() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-checker-pins-") as directory:
        root = Path(directory)
        (root / "tools").mkdir()
        path = root / toolenv.PROJECT
        path.write_text('[dependency-groups]\ndev = ["ty==1", "ruff==2", "hypothesis==3"]\n', encoding="utf-8")
        ensure(toolenv.checker_pins(root) == {"ty": "1", "ruff": "2"},
               "test generators must remain separate from the checker executables")
        for dependencies in ('["ty>=1", "ruff==2", "hypothesis==3"]',
                             '["ty==1", "ty==1", "ruff==2", "hypothesis==3"]',
                             '["ty==1", "ruff==2", "hypothesis>=3"]',
                             '["ty==1", "ruff==2", "hypothesis==3.*"]',
                             '["ty==1", "ruff==2"]', '["ty==1", "hypothesis==3"]', '"invalid"'):
            path.write_text(f"[dependency-groups]\ndev = {dependencies}\n", encoding="utf-8")
            try:
                toolenv.checker_pins(root)
            except TypeError, ValueError:
                continue
            raise AssertionError(f"invalid exact checker pin policy accepted: {dependencies}")


def _command_environments() -> None:
    """Intercept the uv call before any gate, guest command or installation starts."""
    root = TOOLS.parent
    runtime = toolenv.environment(root, sys.platform)
    dev = toolenv.environment(root, sys.platform, development=True)
    ensure(dev != runtime and toolenv.identity(root, runtime) != toolenv.identity(root, dev),
           "exact syncs with different packages must have distinct paths and identities")
    with (patch.dict(os.environ, {toolenv.READY: "stale"}),
          patch.object(run.Command, "guest_only", return_value=False),
          patch.object(toolenv.shutil, "which", return_value="uv"),
          patch.object(toolenv.subprocess, "run", return_value=subprocess.CompletedProcess([], 7)) as launch):
        for argv in (["check"], ["gate", "--docs"], ["--docs"], ["dependency-audit"],
                     ["boot-crypto", "verify"], ["model", "lane"], ["proofs", "status"], ["selftest"]):
            ensure(run.main(argv) == 7, f"runtime dispatch failed for {argv}")
            call = launch.call_args
            ensure("--no-dev" in call.args[0] and "--group" not in call.args[0]
                   and call.kwargs["env"]["UV_PROJECT_ENVIRONMENT"] == str(runtime),
                   f"{argv} must omit development packages")
        for argv in ([], ["--check"], ["gate", "--tests"], ["test"], ["typecheck"],
                     ["prepare", "python"], ["provision"], ["fanout", "finish"]):
            ensure(run.main(argv) == 7, f"development dispatch failed for {argv}")
            call = launch.call_args
            command = call.args[0]
            ensure("--no-dev" not in command and command[command.index("--group") + 1] == "dev"
                   and call.kwargs["env"]["UV_PROJECT_ENVIRONMENT"] == str(dev),
                   f"{argv} needs the locked development tools")
        launch.reset_mock()
        with patch.object(sys, "prefix", str(dev)):
            os.environ[toolenv.READY] = toolenv.identity(root, dev)
            ensure(toolenv.bootstrap(root, ["check"]) is None, "a gate child must reuse its parent")
            launch.assert_not_called()
        with patch.object(sys, "prefix", str(runtime)):
            os.environ[toolenv.READY] = toolenv.identity(root, runtime)
            ensure(run.main(["test"]) == 7, "a runtime child needing test libraries must sync")
            ensure(launch.call_args.kwargs["env"]["UV_PROJECT_ENVIRONMENT"] == str(dev),
                   "a test cannot change the runtime environment under a running tool")


def cases() -> list[Case]:
    return [Case("locked resolver refuses stale input before dispatch", _locked_resolution),
            Case("locked environments follow the command and its parent", _command_environments),
            Case("checker dependencies remain exact and unique", _exact_checker_pins)]
