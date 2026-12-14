# SPDX-License-Identifier: Apache-2.0
"""Version consumers have one explicit owner and no guessed interpreter default."""

import os
import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import pyversion
from vos.cli import typecheck
from vos.report import Reporter


def _pinned_version() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-pyversion-") as name:
        root = Path(name)
        path = root / pyversion.PROJECT
        path.parent.mkdir()
        for version, minor in (("3.12.0", "3.12"), ("3.14.11", "3.14"), ("3.99.1", "3.99")):
            path.write_text(f'[project]\nrequires-python = "=={version}"\n',
                            encoding="utf-8", newline="")
            ensure(pyversion.pinned_version(root) == version,
                   "the manifest must select the full Python release")
            ensure(pyversion.supported_minor(root) == minor,
                   "the language target must follow the pin's major and minor")


def _invalid_owner_refuses() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-pyversion-") as name:
        root = Path(name)
        path = root / pyversion.PROJECT
        path.parent.mkdir()
        for text in (None, "[broken\n", "", '[project]\nname = "tools"\n',
                     '[project]\nrequires-python = false\n',
                     *('[project]\nrequires-python = "' + value + '"\n' for value in
                       (">=3.12", ">=3.14,<3.15", ">=3.14.0,<3.15", "==3.14", "==3.14.*",
                        "==03.14.0", "==3.014.0", "==3.14.01", "==3.14.1rc1", "== 3.14.1",
                        "==3.14.1,!=3.14.1", "3.14.1", "===3.14.1"))):
            if text is not None:
                path.write_text(text, encoding="utf-8", newline="")
            try:
                pyversion.supported_minor(root)
            except OSError, ValueError:
                pass
            else:
                raise AssertionError(f"invalid or missing interpreter owner accepted: {text!r}")


def _runtime_follows_manifest() -> None:
    with tempfile.TemporaryDirectory(prefix="vos-pyversion-") as name:
        root = Path(name)
        path = root / pyversion.PROJECT
        path.parent.mkdir()
        for minor in (14, 15):
            path.write_text(f'[project]\nrequires-python = "==3.{minor}.7"\n',
                            encoding="utf-8", newline="")
            with patch.object(pyversion.sys, "version_info", (3, minor, 7, "final", 0)):
                pyversion.require_supported(root)
            for version in ((3, minor - 1, 9, "final", 0), (3, minor + 1, 0, "final", 0),
                            (3, minor, 6, "final", 0), (3, minor, 8, "final", 0),
                            (3, minor, 7, "candidate", 1)):
                with patch.object(pyversion.sys, "version_info", version):
                    try:
                        pyversion.require_supported(root)
                    except ValueError as error:
                        ensure(f"Python 3.{minor}.7" in str(error)
                               and pyversion.PROJECT in str(error),
                               "the diagnostic must identify the version's owner")
                    else:
                        raise AssertionError(f"wrong interpreter accepted: {version}")


def _editor_targets_follow_metadata() -> None:
    report = Reporter()
    editions = (("ty", typecheck.TY_VERSION, "3.11", "3.12", "type Scalar = int\n",
                 ["check", "--output-format", "concise"]),
                ("ruff", typecheck.RUFF_VERSION, "3.9", "3.10",
                 "from typing import Optional\nvalue: Optional[int] = None\n",
                 ["check", "--output-format", "concise"]))
    environment = {key: value for key, value in os.environ.items()
                   if key not in {"PYTHONPATH", "TY_LOG", "TY_LOG_PROFILE"}}
    for tool, pin, older, newer, source, arguments in editions:
        executable = typecheck._pinned(report, tool, pin)
        if executable is None:
            raise AssertionError(f"the pinned checkers must be installed: {report.out!r}")
        with tempfile.TemporaryDirectory(prefix="vos-editor-python-") as name:
            root = Path(name)
            project = root / pyversion.PROJECT
            project.parent.mkdir()
            (project.parent / "probe.py").write_text(source, encoding="utf-8", newline="")
            (project.parent / "ty.toml").write_text('[rules]\nall = "error"\n',
                                                   encoding="utf-8", newline="")
            (project.parent / "ruff.toml").write_text('[lint]\nselect = ["UP045"]\n',
                                                     encoding="utf-8", newline="")
            for minor, expected in ((older, 1 if tool == "ty" else 0),
                                    (newer, 0 if tool == "ty" else 1)):
                project.write_text(f'[project]\nname = "probe"\nversion = "0"\n'
                                   f'requires-python = "=={minor}.1"\n',
                                   encoding="utf-8", newline="")
                result = subprocess.run([executable, *arguments, "probe.py"],
                                        cwd=project.parent, capture_output=True, encoding="utf-8",
                                        env=environment, check=False, timeout=typecheck.TIMEOUT)
                ensure(result.returncode == expected,
                       f"{tool}'s editor discovery ignored requires-python {minor}: "
                       f"{result.returncode}, {result.stdout!r} {result.stderr!r}")


def cases() -> list[Case]:
    return [Case("release and language version follow the manifest", _pinned_version),
            Case("missing and malformed version owners refuse", _invalid_owner_refuses),
            Case("runtime follows the manifest", _runtime_follows_manifest),
            Case("editor targets follow the project metadata", _editor_targets_follow_metadata)]
