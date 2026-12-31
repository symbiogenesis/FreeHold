# SPDX-License-Identifier: Apache-2.0
"""Controls for the [CIC wire differential](../vos/cic_wire.py#replay)."""

import subprocess
import tempfile
from pathlib import Path
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import cic_wire

_RECORD = ("native differential passed declarations=1 wire=20 probes=4 reused=3 "
           "stored_decode=7 stored_pass=8 stored_work=23 stored_arena=64 stored_stack=5 "
           "stored_bytes=224 stored_sealed=9 "
           "indexed_decode=9 indexed_pass=10 indexed_work=29 indexed_arena=40 indexed_stack=5 "
           "indexed_bytes=200 indexed_sealed=12 "
           "shared_decode=11 shared_pass=10 shared_work=31 shared_arena=56 shared_stack=5 "
           "shared_bytes=216 shared_sealed=14 "
           f"opaque_declarations=3 opaque_wire=40 opaque_envelope={'f' * 64} "
           f"controls={'e' * 64} original={'a' * 64} sealed={'b' * 64} "
           f"envelope={'c' * 64} refutation={'d' * 64}")
_ISOLATED = (f"isolated prefix passed original={'a' * 64} sealed={'b' * 64} "
             f"opaque_envelope={'f' * 64}\n")
_INDEPENDENT = ("independent passed prefix=60 parse=25 serialize=35 pass=20 work=100 "
                "arena=200 stack=8 sealed=75 opaque prefix=160 parse=105 serialize=55 "
                "pass=40 work=240 arena=350 stack=12\n")
_JUDGMENT = cic_wire.Judgment(cic_wire.Account(60, 25, 35, 20, 100, 200, 8),
                             cic_wire.Account(160, 105, 55, 40, 240, 350, 12), 75)


def _verdict() -> None:
    ensure(cic_wire.verdict(_RECORD + "\n") == _RECORD, "complete record was refused")
    for bad in ("", _RECORD + "\nerror", _RECORD + "\n" + _RECORD,
                _RECORD[:-1], _RECORD.replace("probes=4", "probes=0"),
                _RECORD.replace("work=23", "work=15"),
                _RECORD.replace("stack=5", "stack=4"),
                _RECORD.replace("bytes=200", "bytes=40"),
                _RECORD.replace("sealed=9", "sealed=7"),
                _RECORD.replace("reused=3", "reused=0"),
                _RECORD.replace("shared_pass=10", "shared_pass=9").replace("work=31", "work=29"),
                _RECORD.replace("arena=40", "arena=10").replace("bytes=200", "bytes=170"),
                _RECORD.replace("opaque_declarations=3", "opaque_declarations=1"),
                _RECORD.replace("opaque_wire=40", "opaque_wire=20"),
                _RECORD.replace("f" * 64, "c" * 64),
                _RECORD.replace("b" * 64, "a" * 64), _RECORD.replace("d" * 64, "c" * 64),
                _RECORD.replace("e" * 64, "d" * 64), _RECORD.replace("controls=", "other=")):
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
        (switch / "bin/ocamlopt").write_bytes(b"ocaml")
        lane = base / "guest"

        def fake(work: Path, environment: dict[str, str], *command: str) -> str:
            if command[-1] == "bounded.ml":
                ensure(command[0] == str(switch / "bin/ocamlopt")
                       and "-package" not in command, "checker linked through the kernel")
                (work / "bounded").write_bytes(b"standalone")
            if command[0] == str(work / "bounded"):
                return _INDEPENDENT
            if command[-1] == "ProofSupport.v":
                (work / "ProofSupport.vo").write_bytes(b"object")
            if command[-1] == "Replay.v":
                ensure(len(environment["FH_CIC_BUILD"]) == 64, "missing build commitment")
                ensure(environment["FH_CIC_STAGE"] == "export", "wrong export stage")
                (root / cic_wire.INDEPENDENT).write_bytes(b"replacement")
                return _RECORD
            if command[-1] == "Isolated.v":
                return _ISOLATED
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


def _isolated() -> None:
    with tempfile.TemporaryDirectory(prefix="cic-isolated-") as name:
        work = Path(name)
        source = {"FH_CIC_BUILD": "identity", "FH_CIC_STAGE": "export"}
        with patch.object(cic_wire, "_run", return_value=_ISOLATED) as runner:
            cic_wire._isolated(work, source, "rocq", _RECORD)
            runner.assert_called_once_with(work, {
                "FH_CIC_BUILD": "identity", "FH_CIC_STAGE": "replay",
                "FH_CIC_ORIGINAL": "c" * 64, "FH_CIC_SEALED": "d" * 64,
                "FH_CIC_OPAQUE": "f" * 64,
            }, "rocq", "c", "-q", "-noinit", "Isolated.v")
            ensure((work / "Isolated.v").read_text(encoding="ascii")
                   == 'Declare ML Module "fh_cic_wire".\n', "isolated checker imports declarations")
        for bad in ("", _ISOLATED * 2, _ISOLATED + "diagnostic",
                    _ISOLATED.replace("b" * 64, "a" * 64),
                    _ISOLATED.replace("f" * 64, "d" * 64),
                    _ISOLATED.replace("a" * 64, "c" * 64)):
            with patch.object(cic_wire, "_run", return_value=bad):
                try:
                    cic_wire._isolated(work, source, "rocq", _RECORD)
                except ValueError as error:
                    ensure("isolated replay" in str(error), f"wrong isolated refusal {error}")
                else:
                    raise AssertionError(f"unexpected isolated verdict {bad!r}")


def _independent() -> None:
    with tempfile.TemporaryDirectory(prefix="cic-independent-") as name:
        work = Path(name)
        source = {"FH_CIC_BUILD": "identity"}
        with patch.object(cic_wire, "_run", return_value=_INDEPENDENT) as runner:
            judgment = cic_wire._independent(work, source, _RECORD)
            ensure(judgment == _JUDGMENT, "missing judgment charges")
            runner.assert_called_once_with(work, source, str(work / "bounded"), "identity",
                                           "e" * 64, "c" * 64, "d" * 64, "f" * 64)
        for bad in ("", _INDEPENDENT * 2, _INDEPENDENT + "diagnostic",
                    _INDEPENDENT.replace("work=100", "work=99"),
                    _INDEPENDENT.replace("prefix=60", "prefix=59"),
                    _INDEPENDENT.replace("parse=25", "parse=24"),
                    _INDEPENDENT.replace("pass=20", "pass=21"),
                    _INDEPENDENT.replace("arena=200", "arena=20"),
                    _INDEPENDENT.replace("stack=8", "stack=0"),
                    _INDEPENDENT.replace("sealed=75", "sealed=60"),
                    _INDEPENDENT.replace("sealed=75", "sealed=80"),
                    _INDEPENDENT.replace("work=240", "work=241"),
                    _INDEPENDENT.replace("serialize=55", "serialize=56"),
                    _INDEPENDENT.replace("parse=105 serialize=55", "parse=120 serialize=40"),
                    _INDEPENDENT.replace("arena=350", "arena=80"),
                    _INDEPENDENT.partition(" opaque ")[0]):
            with patch.object(cic_wire, "_run", return_value=bad):
                try:
                    cic_wire._independent(work, source, _RECORD)
                except ValueError as error:
                    ensure("independent CIC" in str(error), f"wrong checker refusal {error}")
                else:
                    raise AssertionError(f"accepted malformed judgment {bad!r}")


def _diagnostics() -> None:
    for status, diagnostic in ((1, ""), (0, "plugin warning")):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess(
                ["rocq"], status, stdout=_RECORD, stderr=diagnostic)):
            try:
                cic_wire._run(Path(), {}, "rocq")
            except ValueError:
                continue
            raise AssertionError("native failure or diagnostic escaped")


def _credits() -> None:
    with tempfile.TemporaryDirectory(prefix="cic-credits-") as name:
        work = Path(name)
        source = work / "external.v"
        source.write_bytes(b"wrong edition")
        with patch.object(cic_wire, "_run") as compiler:
            try:
                cic_wire._check_credits(work, {}, "rocq", source, _RECORD, _JUDGMENT)
            except ValueError as error:
                ensure("identity" in str(error), f"wrong refusal {error}")
            else:
                raise AssertionError("compiled unreviewed credit laws")
            compiler.assert_not_called()

        seen: list[str] = []
        marker = cic_wire.proofaudit.MARKER
        report = "".join(f"{marker}Measured.{reader}\nClosed under the global context\n"
                         for reader in (*cic_wire.READERS, "independent", "monotone"))

        def fake(_work: Path, _environment: dict[str, str], *command: str) -> str:
            seen.append(command[-1])
            return report if command[-1] == "Audit.v" else ""

        with (patch.object(cic_wire, "CREDIT_LAWS", cic_wire.receipts.digest(source)),
              patch.object(cic_wire, "_run", fake)):
            cic_wire._check_credits(work, {}, "rocq", source, _RECORD, _JUDGMENT)
            measured = (work / "Measured.v").read_text(encoding="ascii")
            ensure("stored := paid_trial 7%N 8%N 23%N" in measured
                   and "indexed := paid_trial 9%N 10%N 29%N" in measured
                   and "shared := paid_trial 11%N 10%N 31%N" in measured
                   and "independent := paid_trial 60%N 20%N 100%N" in measured
                   and "monotone := paid_trial 160%N 40%N 240%N" in measured,
                   "proof client lost the reader's actual measurements")
            ensure(seen == ["resource_credits.v", "Trial.v", "Measured.v", "Audit.v", "Measured"],
                   f"missing credit checks {seen}")
            baseline = report
            for reader in (*cic_wire.READERS, "independent", "monotone"):
                report = baseline.replace(f"Measured.{reader}\nClosed under the global context",
                                          f"Measured.{reader}\nAxioms:\nleak : False")
                try:
                    cic_wire._check_credits(work, {}, "rocq", source, _RECORD, _JUDGMENT)
                except ValueError as error:
                    ensure("has assumptions" in str(error), f"wrong refusal {error}")
                else:
                    raise AssertionError(f"accepted assumed credit client {reader}")


def cases() -> list[Case]:
    return [Case("wire-verdict", _verdict),
            Case("wire-source-drift", _drift),
            Case("wire-isolated", _isolated),
            Case("wire-independent", _independent),
            Case("wire-native-diagnostics", _diagnostics),
            Case("wire-credit-laws", _credits)]
