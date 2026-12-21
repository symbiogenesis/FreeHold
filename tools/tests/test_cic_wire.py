# SPDX-License-Identifier: Apache-2.0
"""Controls for the [CIC wire differential](../vos/cic_wire.py#replay)."""

import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import cic_wire

_RECORD = ("native differential passed declarations=1 wire=20 probes=4 "
           "stored_decode=7 stored_pass=8 stored_work=23 stored_arena=64 stored_stack=5 "
           "stored_bytes=224 stored_sealed=9 "
           "indexed_decode=9 indexed_pass=10 indexed_work=29 indexed_arena=40 indexed_stack=5 "
           "indexed_bytes=200 indexed_sealed=12 "
           f"original={'a' * 64} sealed={'b' * 64} envelope={'c' * 64} refutation={'d' * 64}")


def _verdict() -> None:
    ensure(cic_wire.verdict(_RECORD + "\n") == _RECORD, "complete record was refused")
    for bad in ("", _RECORD + "\nerror", _RECORD + "\n" + _RECORD,
                _RECORD[:-1], _RECORD.replace("probes=4", "probes=0"),
                _RECORD.replace("work=23", "work=15"),
                _RECORD.replace("stack=5", "stack=4"),
                _RECORD.replace("bytes=200", "bytes=40"),
                _RECORD.replace("sealed=9", "sealed=7"),
                _RECORD.replace("arena=40", "arena=10").replace("bytes=200", "bytes=170"),
                _RECORD.replace("b" * 64, "a" * 64), _RECORD.replace("d" * 64, "c" * 64)):
        try:
            cic_wire.verdict(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted malformed record {bad!r}")


def _drift() -> None:
    with tempfile.TemporaryDirectory(prefix="cic-wire-") as name:
        base = Path(name)
        root = base / "src"
        for path in cic_wire.INPUTS:
            f = root / path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_bytes(b"fixture")
        switch = base / cic_wire.proofenv.ROCQ_SWITCH
        (switch / "bin").mkdir(parents=True)
        (switch / "bin/rocq").write_bytes(b"compiler")
        lane = base / "guest"

        def fake(work: Path, environment: dict[str, str], *command: str) -> str:
            if command[-1] == "ProofSupport.v":
                (work / "ProofSupport.vo").write_bytes(b"object")
            if command[-1] == "Replay.v":
                ensure(len(environment["FH_CIC_BUILD"]) == 64, "missing build commitment")
                (root / cic_wire.PLUGIN).write_bytes(b"replacement")
                return _RECORD
            return ""

        with (patch.object(cic_wire.proofenv, "opam_root", return_value=base),
              patch.object(cic_wire.proofenv, "lane_root", return_value=lane),
              patch.object(cic_wire.proofenv, "lane_of", return_value="fixture"),
              patch.object(cic_wire, "_run", fake)):
            try:
                cic_wire.replay(root)
            except ValueError as error:
                ensure("sources changed" in str(error), f"wrong refusal {error}")
            else:
                raise AssertionError("valid verdict survived source drift")
        ensure(not any(lane.iterdir()), "guest compilation artifacts escaped their run")


def _diagnostics() -> None:
    for status, diagnostic in ((1, ""), (0, "plugin warning")):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                ["rocq"], status, stdout=_RECORD, stderr=diagnostic)):
            try:
                cic_wire._run(Path(), {}, "rocq")
            except ValueError:
                continue
            raise AssertionError("native failure or diagnostic escaped")


def cases() -> list[Case]:
    return [Case("wire-verdict", _verdict),
            Case("wire-source-drift", _drift),
            Case("wire-native-diagnostics", _diagnostics)]
