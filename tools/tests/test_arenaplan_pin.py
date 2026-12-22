# SPDX-License-Identifier: Apache-2.0
"""Check the offline ArenaPlan pin, including edits and unexpected modules."""

import shutil
import tempfile
from pathlib import Path

from tests.harness import TOOLS, Case, ensure
from vos import arenaplan_pin as pin
from vos.cli import arenaplan_pin as command


def _refused(root: Path) -> None:
    try:
        command.check(root)
    except ValueError:
        return
    raise AssertionError("accepted an altered ArenaPlan snapshot")


def _snapshot() -> None:
    revision = command.check(TOOLS.parent)
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        for name in (*pin.SOURCES, pin.NOTICE, pin.MANIFEST, "LICENSE.md"):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(TOOLS.parent / name, root / name)
        ensure(command.check(root) == revision, "pin check must work without Git or the upstream")
        for name in (*pin.SOURCES, pin.NOTICE, "LICENSE.md"):
            path = root / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            _refused(root)
            path.write_bytes(original)
        (root / pin.PACKAGE / "extra.py").write_bytes(b"")
        _refused(root)


def _immutable_revision() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        for revision in ("HEAD", "main", "a" * 39, "0" * 40 + "~1"):
            try:
                command.sync(root, root, revision)
            except ValueError:
                continue
            raise AssertionError("refresh must require a full commit ID")


def cases() -> list[Case]:
    return [Case("ArenaPlan snapshot matches the reviewed import", _snapshot),
            Case("ArenaPlan refresh requires an immutable revision", _immutable_revision)]
