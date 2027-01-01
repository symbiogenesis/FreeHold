# SPDX-License-Identifier: Apache-2.0
"""Selected-file preparation respects ownership, locked editions and no-build scope."""

import io
import os
import subprocess
import tarfile
import tempfile
from pathlib import Path
from unittest.mock import patch

import run
from ci import model_hooks
from tests.harness import TOOLS, Case, ensure
from vos import receipts
from vos.cli import prepare


def _selection() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-prepare-") as name:
        root = Path(name).resolve()
        (root / "tools").mkdir()
        path = root / "tools/selected.py"
        path.write_text("import os\n", encoding="utf-8")
        ensure(prepare.selected(root, [str(path)], "python") == ["tools/selected.py"],
               "ordinary absolute selection was not normalized")
        for paths in ([], [str(path), "tools/selected.py"], ["tools/../tools/selected.py"], [str(TOOLS / "run.py")]):
            try:
                prepare.selected(root, paths, "python")
            except ValueError:
                pass
            else:
                raise AssertionError(f"ambiguous or escaping selection accepted: {paths}")
        (root / "model/dependencies").mkdir(parents=True)
        dependency = root / "model/dependencies/vendor.c"
        dependency.write_text("int x;\n", encoding="utf-8")
        try:
            prepare.selected(root, [str(dependency)], "model")
        except ValueError:
            pass
        else:
            raise AssertionError("dependency formatting accepted")


def _locked_formatter() -> None:
    root = TOOLS.parent
    pin = prepare.toolenv.checker_pins(root)["ruff"]
    version = subprocess.CompletedProcess([], 0, stdout=f"ruff {pin}\n", stderr="")
    result = subprocess.CompletedProcess([], 0)
    with patch.object(prepare.subprocess, "run", side_effect=[version, result]) as invoke:
        ensure(prepare.python_prepare(root, ["tools/run.py"], check=True) == 0, "check failed")
        argv = invoke.call_args.args[0]
        ensure("--fix" not in argv and argv[-1] == str(root / "tools/run.py") and "I" in argv,
               "read-only preparation rewrote files or selected unrelated rules")
        ensure(argv[argv.index("--target-version") + 1]
               == "py" + prepare.pyversion.supported_minor(root).replace(".", ""),
               "explicit-config preparation must use the manifest target")
        ensure(invoke.call_args.kwargs["cwd"] == root / "tools",
               "import classification must use the gate's Python source root")
    with patch.object(prepare.subprocess, "run", side_effect=[version, result]) as invoke:
        ensure(prepare.python_prepare(root, ["tools/run.py"], check=False) == 0, "fix failed")
        ensure("--fix" in invoke.call_args.args[0], "import ordering repair was not requested")
    wrong = subprocess.CompletedProcess([], 0, stdout="ruff 0.0.1\n", stderr="")
    with patch.object(prepare.subprocess, "run", return_value=wrong) as invoke:
        try:
            prepare.python_prepare(root, ["tools/run.py"], check=False)
        except ValueError:
            ensure(invoke.call_count == 1, "wrong edition still performed a rewrite")
        else:
            raise AssertionError("unlocked formatter accepted")


def _locked_model_hooks() -> None:
    root = TOOLS.parent
    result = subprocess.CompletedProcess([], 0)
    with tempfile.TemporaryDirectory(prefix="vos-prepare-lane-") as name:
        base = Path(name).resolve()
        lane_env = prepare.env.Environment(root, root / "model", base / "build", base / "logs",
                                           "", 4, 8192, 4, 4)
        with (patch.object(prepare.sys, "platform", "linux"),
              patch.object(prepare.env, "filesystem", return_value="ext4"),
              patch.dict(os.environ, {"VIRTUAL_ENV": "foreign", prepare.toolenv.READY: "foreign"}),
              patch.object(prepare.toolenv, "bootstrap") as bootstrap,
              patch.object(prepare.env, "load", return_value=lane_env),
              patch.object(prepare.shutil, "which", return_value="/usr/bin/uv"),
              patch.object(prepare.subprocess, "run", return_value=result) as invoke):
            ensure(run.main(["prepare", "model", "--path", "model/README.md"]) == 0, "model prepare failed")
            bootstrap.assert_not_called()
            ensure(invoke.call_count == 1, "model hooks must synchronize only once")
            argv = invoke.call_args.args[0]
            child = invoke.call_args.kwargs["env"]
            ensure(argv[:9] == ["/usr/bin/uv", "run", "--project", "tools", "--locked", "--exact",
                                "--only-group", "model", "--no-python-downloads"],
                   "model preparation must use the locked model group")
            ensure(argv[9:] == ["python", "tools/ci/model_hooks.py", "--files", "model/README.md"],
                   "model preparation must run the shared driver on the selected files")
            ensure(child["UV_PROJECT_ENVIRONMENT"] == str(base / "build" / "model-hooks" / "venv-model"),
                   "model preparation must pass isolated prek and uv environments")
            ensure("VIRTUAL_ENV" not in child and prepare.toolenv.READY not in child,
                   "the hook environment inherited another launcher's activation")
        with (patch.object(prepare.sys, "platform", "win32"),
              patch.dict(os.environ, {"CHERIASM_OFFLINE": "1"}),
              patch("vos.cheriasm_pin.prepare") as assembler,
              patch.object(run, "_run_in_wsl", return_value=0) as dispatch):
            ensure(run.main(["prepare", "model", "--path", "model/README.md"]) == 0,
                   "model preparation must reach WSL even without a local assembler")
            dispatch.assert_called_once()
            assembler.assert_not_called()


def _oxfmt_identity() -> None:
    for arch, asset in model_hooks.ASSETS.items():
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = b"fixture"
            archive = root / f"oxfmt-{asset.target}.tar.gz"
            with tarfile.open(archive, "w:gz") as bundle:
                entry = tarfile.TarInfo(asset.executable)
                entry.size = len(payload)
                bundle.addfile(entry, io.BytesIO(payload))
            fixture = model_hooks.Oxfmt(asset.target, receipts.digest(archive), receipts.digest_bytes(payload))
            target = fixture._install(root, "", "oxfmt", nested=False)
            ensure(target.read_bytes() == payload, f"{arch} installed a different member")
            target.write_bytes(b"changed")
            for broken in ("executable", "archive"):
                if broken == "archive":
                    target.unlink()
                    archive.write_bytes(b"changed")
                try:
                    fixture._install(root, "", "oxfmt", nested=False)
                except ValueError:
                    pass
                else:
                    raise AssertionError(f"{arch} accepted changed {broken}")


def _hook_dispatch() -> None:
    with (patch.object(model_hooks, "install", return_value=Path("reviewed-executable")),
          patch.object(model_hooks.subprocess, "run", return_value=subprocess.CompletedProcess([], 7)) as run):
        for paths in (["--files", "model/config/verifiedos.json"], ["--all-files"]):
            ensure(model_hooks.main(paths) == 7, "a failed hook must fail preparation and CI")
            command = run.call_args.args[0]
            child = run.call_args.kwargs["env"]
            ensure(command[-len(paths):] == paths and child["MODEL_OXFMT"] == "reviewed-executable"
                   and Path(command[0]) == Path(child["UV_PROJECT_ENVIRONMENT"]) / "bin/prek",
                   "the verified binaries and the exact selection must reach prek")


def cases() -> list[Case]:
    return [Case("contained explicit selection", _selection),
            Case("Oxfmt archive and binary identities", _oxfmt_identity),
            Case("model driver selection and refusals", _hook_dispatch),
            Case("locked import formatter and check-only mode", _locked_formatter),
            Case("locked model hook runner and uv environment", _locked_model_hooks)]
