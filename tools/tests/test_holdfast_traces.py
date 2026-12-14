# SPDX-License-Identifier: Apache-2.0
"""Compare all protected packet effects even when the displayed fingerprints agree."""

import gzip
import hashlib
import json
import tempfile
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import asm, holdfast_cold_branch, holdfast_pin, holdfast_readiness, image, trace
from vos.corpus import find_root
from vos.retained_evidence import read_record

_BUNDLE = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-6bd3175-20261213"


def _protected_traces() -> None:
    report = json.loads(read_record(_BUNDLE / "protected-entry-report.json"))
    verified = {"revision": report["producer_revision"], "target_tools": {}}
    expected = holdfast_readiness._packet_identities(verified, report, {}, _BUNDLE, retained=True)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for name, case in report["cases"].items():
            raw = gzip.decompress(read_record(_BUNDLE / f"{name}.sail.log.gz"))
            # A changed launcher diagnostic is outside the normalized trace.
            data = b"portable replay\n" + raw
            (directory / f"{name}.sail.log").write_bytes(data)
            case["log_sha256"] = hashlib.sha256(data).hexdigest()

        actual = holdfast_readiness._packet_identities(verified, report, {}, directory, retained=False)
        ensure(actual == expected, "non-trace output changed protected packet identity")
        for name, case in report["cases"].items():
            path = directory / f"{name}.sail.log"
            original = path.read_bytes()
            changed = original.replace(b"X 4 1 C800000000000000", b"X 4 0 C800000000000000", 1)
            ensure(original != changed, f"missing {name} tag control")
            path.write_bytes(changed)
            try:
                holdfast_readiness._packet_identities(verified, report, {}, directory, retained=False)
            except holdfast_readiness.ReadinessError as exc:
                ensure(f"{name} Sail log digest" in str(exc), str(exc))
            else:
                raise AssertionError(f"accepted stale {name} log digest")
            case["log_sha256"] = hashlib.sha256(changed).hexdigest()
            with patch.object(trace, "digest", side_effect=[report["cases"][key]["normalized_trace_digest"]
                                                           for key in ("overlap", "short", "truncated")]):
                actual = holdfast_readiness._packet_identities(verified, report, {}, directory, retained=False)
            ensure(actual["cases"][name]["normalized_trace_sha256"] != expected["cases"][name]["normalized_trace_sha256"],
                   f"matching short digest hid the changed {name} tag")
            path.write_bytes(original)
            case["log_sha256"] = hashlib.sha256(original).hexdigest()


def _first_slice_control() -> None:
    receipt = json.loads(gzip.decompress(read_record(_BUNDLE / "qualification.json.gz")))
    holdfast_cold_branch.identities(receipt)
    control = receipt["scalar_cold_branch"]
    pc = asm.TEXT_BASE + 4
    control["pc"] = pc
    records = [f"I 0 {asm.TEXT_BASE:016X} 00000013", "X 4 1 C800000000000000",
               f"W {asm.DATA_BASE:016X} 8 0 0000000000000001"]
    passing = receipt["purecap_cheri_runs"]["pass"]
    passing.update(records=len(records), trace_digest=trace.digest(trace.normalize_commit(records)))

    def executable(word: int) -> bytes:
        return image.elf_bytes([
            image.FixedSection(".text", asm.TEXT_BASE, bytes.fromhex("13000000") + word.to_bytes(4, "little"), executable=True),
            image.FixedSection(".data", asm.DATA_BASE, bytes(8), writable=True),
        ], {"__slice_fail": (".text", pc), "tohost": (".data", asm.DATA_BASE)}, asm.TEXT_BASE)

    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        (directory / "scalar-cold-branch").mkdir()

        def write(name: str, elf: bytes, lines: list[str], process: dict[str, Any]) -> None:
            raw = ("\n".join([*lines, "SUCCESS"]) + "\n").encode()
            stderr = name.encode()
            for suffix, data in ((".elf", elf), (".sail.log", raw + stderr)):
                (directory / (name + suffix)).write_bytes(data)
                receipt["artifacts_sha256"][f"{receipt['directory']}/{name}{suffix}"] = hashlib.sha256(data).hexdigest()
            process.update(stdout_bytes=len(raw), stderr_bytes=len(stderr), stdout_sha256=hashlib.sha256(raw).hexdigest(),
                           stderr_sha256=hashlib.sha256(stderr).hexdigest(), log_sha256=hashlib.sha256(raw + stderr).hexdigest())

        def check(error: str = "") -> None:
            try:
                expected = holdfast_cold_branch.identities(receipt)
                result = holdfast_cold_branch.verify(directory, receipt, expected)
            except ValueError as exc:
                ensure(bool(error) and error in str(exc), str(exc))
            else:
                ensure(not error and result["records"] == len(records), f"missed cold-branch refusal {error}")

        write("purecap_pass", executable(0x0010051B), records, passing["process"])
        mutant = executable(control["word"])
        name = "scalar-cold-branch/vector-error-branch"
        process = control["process"]
        write(name, mutant, records, process)
        check()
        control["word"] = float(control["word"])
        check("site or word")
        control["word"] = int(control["word"])
        control["pc"] += 4
        check("sole failure return")
        control["pc"] = pc
        write(name, mutant + b"!", records, process)
        check("one-word scalar mutation")
        write(name, mutant, [records[0], "X 4 0 C800000000000000", records[2]], process)
        check("normalized Sail records differ")
        write(name, mutant, [*records, f"I 1 {pc:016X} {control['word']:08X}"], process)
        check("failure branch untaken")
        write(name, mutant, records, process)
        process.update(stdout_bytes=0, stderr_bytes=process["stdout_bytes"] + process["stderr_bytes"],
                       stdout_sha256=hashlib.sha256(b"").hexdigest(), stderr_sha256=process["log_sha256"])
        check("stderr")
        write(name, mutant, records, process)
        process["stdout_sha256"] = "a" * 64
        check("simulator stream binding")
        process["command"][-1] = passing["process"]["command"][-1]
        check("simulator process")


def cases() -> list[Case]:
    return [
        Case("holdfast-protected-trace-identities", _protected_traces),
        Case("holdfast-first-slice-cold-branch", _first_slice_control),
    ]
