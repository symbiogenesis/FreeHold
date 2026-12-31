# SPDX-License-Identifier: Apache-2.0
"""Check the offline ArenaPlan pin, including edits and unexpected modules."""

import json
import os
import shutil
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import arenaplan_pin as pin
from vos.cli import arenaplan_pin as command
from vos.register import REGISTER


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
        record = pin.read(TOOLS.parent)
        shutil.copytree(TOOLS.parent / record.directory, root / record.directory)
        for name in (*pin.PROOFS, pin.NOTICE, pin.MANIFEST, "LICENSE.md", REGISTER):
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(TOOLS.parent / name, root / name)
        ensure(command.check(root) == revision, "pin check must work without Git or the upstream")
        for name in (*pin.sources(root), pin.NOTICE, "LICENSE.md"):
            path = root / name
            original = path.read_bytes()
            path.write_bytes(original + b"\n")
            _refused(root)
            path.write_bytes(original)
        manifest = root / pin.MANIFEST
        saved = manifest.read_bytes()
        for model in (*pin.MODELS, "bindings/python/module.c", "generated/first_fit.c", "src/first_fit_u64.hf"):
            item = json.loads(saved)
            del item["sha256"][model]
            manifest.write_text(json.dumps(item), encoding="utf-8")
            _refused(root)
        for name in pin.PROOFS:
            item = json.loads(saved)
            item["rocq"]["sha256"][name] = "0" * 64
            manifest.write_text(json.dumps(item), encoding="utf-8")
            _refused(root)
        manifest.write_bytes(saved)
        proof = root / pin.PROOFS[0]
        original = proof.read_bytes()
        proof.write_bytes(original.replace(b"SHA256:", b"SHA256: 0"))
        _refused(root)
        proof.write_bytes(original)
        for extra in ("extra.py", "generated/extra.c"):
            path = root / record.directory / extra
            path.write_bytes(b"")
            _refused(root)
            path.unlink()


def _prepare() -> None:
    source = pin.read(TOOLS.parent)
    files = {name: (TOOLS.parent / source.directory / name).read_bytes() for name in source.hashes}
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory).resolve()
        manifest = root / pin.MANIFEST
        manifest.parent.mkdir(parents=True)
        shutil.copyfile(TOOLS.parent / pin.MANIFEST, manifest)
        target = root / source.directory
        with (patch.dict(os.environ, VOS_ARENAPLAN_OFFLINE="1"),
              patch.object(pin.subprocess, "run", side_effect=AssertionError("unexpected network"))):
            try:
                pin.prepare(root)
            except ValueError:
                pass
            else:
                raise AssertionError("accepted absent dependency in offline mode")
        for changed in ({**files, "bindings/python/module.c": b"wrong"}, {**files, "generated/surprise.c": b""}):
            with patch.object(pin, "snapshot", return_value=changed):
                try:
                    pin.prepare(root, root)
                except ValueError:
                    pass
                else:
                    raise AssertionError("published a different upstream package")
            ensure(not target.exists(), "failed preparation published a partial import directory")
        with patch.object(pin, "snapshot", return_value=files) as snapshot:
            ensure(pin.prepare(root, root) == target, "prepared the wrong cache location")
            snapshot.assert_called_once_with(root, source.revision)
        with patch.object(pin.subprocess, "run", side_effect=AssertionError("offline Git invocation")):
            ensure(pin.prepare(root) == target, "prepared dependency requires a network or Git")
            (target / "bindings/python/module.c").write_bytes(b"drift")
            try:
                pin.prepare(root)
            except ValueError:
                pass
            else:
                raise AssertionError("corrupt cached planner accepted")
        record = json.loads(manifest.read_bytes())
        record["sha256"]["src/../escape.hf"] = "0" * 64
        manifest.write_text(json.dumps(record), encoding="utf-8")
        try:
            pin.read(root)
        except ValueError:
            return
        raise AssertionError("accepted a source outside the package")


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
            Case("ArenaPlan verified preparation and offline reuse", _prepare),
            Case("ArenaPlan refresh requires an immutable revision", _immutable_revision)]
