# SPDX-License-Identifier: Apache-2.0
"""Exercise the real native planner and the offline build boundary."""

import importlib
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import arenaplan_native as native
from vos import arenaplan_pin as pin


def _placement() -> None:
    root = TOOLS.parent
    source = root / pin.read(root).directory
    native.activate(root, source)
    binding = importlib.import_module("arenaplan")
    ensure(binding.__file__ is not None and Path(binding.__file__).relative_to(root).as_posix()
           in native.sources(root, source), "planner receipts must identify the loaded extension")
    rows = [(4, 1, 0, 2), (3, 1, 1, 3), (2, 1, 2, 4)]
    ensure(binding.place(rows, capacity=7) == (0, 4, 0), "incorrect interval reuse")
    ensure(binding.place(rows, capacity=6) is None, "planner exceeded capacity")
    for count in (513, 633):
        ensure(binding.place([(1, 1, 0, 1)] * count, count) == tuple(range(count)),
               "unexpected native placement for large batch")


def _refused(root: Path, source: Path) -> None:
    try:
        native.sources(root, source)
    except ValueError:
        return
    raise AssertionError("accepted an altered native build")


def _cache() -> None:
    checkout = TOOLS.parent
    source = checkout / pin.read(checkout).directory
    module = native._prepare(checkout, source)
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        builder = root / native._BUILDER
        builder.parent.mkdir(parents=True)
        shutil.copyfile(checkout / native._BUILDER, builder)
        copied = root / source.relative_to(checkout)
        directory = native._directory(root, copied)
        shutil.copytree(module.parent, directory)
        with patch.object(native, "_build", side_effect=AssertionError("unexpected rebuild")):
            ensure(native._prepare(root, copied) == directory / module.name, "cache must work offline")
        extra = directory / "arenaplan.py"
        extra.write_bytes(b"")
        _refused(root, copied)
        extra.unlink()
        for name in ("build.sha256", module.name):
            path = directory / name
            original = path.read_bytes()
            path.write_bytes(original + b"bad")
            _refused(root, copied)
            path.unlink()
            _refused(root, copied)
            path.write_bytes(original)
        other = copied.with_name("0" * 40)
        with patch.object(native, "_build", side_effect=ValueError("build failed")):
            try:
                native._prepare(root, other)
            except ValueError as error:
                ensure(str(error) == "build failed", "lost native build failure")
            else:
                raise AssertionError("unexpectedly reused a different revision")
        ensure(not native._directory(root, other).exists(), "published an incomplete build")
        shutil.copytree(directory, native._directory(root, other))
        _refused(root, other)


def cases() -> list[Case]:
    return [Case("ArenaPlan native binding and batch placement", _placement),
            Case("ArenaPlan native build integrity and reuse", _cache)]
