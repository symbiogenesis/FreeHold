# SPDX-License-Identifier: Apache-2.0
"""Mutation controls for the [protected history reader](../vos/holdfast_packet_history.py#verify)."""

import gzip
import json
from collections.abc import Callable
from copy import deepcopy
from typing import Any

from tests.harness import Case, ensure
from vos import asm, dialect, holdfast_pin, trace
from vos import holdfast_packet_caller as caller
from vos import holdfast_packet_history as history
from vos.corpus import find_root
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record

type Data = dict[str, Any]
type Inputs = tuple[Data, Data, Data, Data, dict[str, bytes], Data]


def _fixture() -> Inputs:
    root = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-36bfa91-20261227"

    def record(name: str) -> Data:
        raw = read_record(root / name)
        return json.loads(gzip.decompress(raw) if name.endswith(".gz") else raw, object_pairs_hook=unique_object)

    logs = {name: gzip.decompress(read_record(root / f"history-{name}.sail.log.gz")) for name in history.ALL_CASES}
    return (record("protected-history.json"), record("verifiedos-handoff.json.gz"),
            record("protected-entry-report.json"), record("qualification.json.gz"), logs,
            record("packet-source-core.json"))


def _verify(inputs: Inputs) -> Data:
    report, handoff, protected, qualification, logs, core = inputs
    return history.verify(report, handoff, protected, qualification, logs, core=core)


def _reject(inputs: Inputs, reason: str) -> None:
    try:
        _verify(inputs)
    except ValueError as error:
        ensure(reason in str(error), f"expected {reason}, got {error}")
    else:
        raise AssertionError(f"accepted changed protected packet history {reason}")


def _identity() -> None:
    inputs = _fixture()
    report = inputs[0]
    result = _verify(inputs)
    ensure(result["cases"] == len(history.ALL_CASES) and result["theorems"] == len(report["rocq"]["theorems"])
           and result["retired"] == sum(sum(c["replayed_instructions"].values()) for c in report["cases"].values())
           and result["peak_stack_bytes"] == 240 and result["axioms"] == []
           and result["deployed_claims_closed"] is False, "protected packet summary differs")
    changes: list[tuple[Callable[[Data], object], str]] = [
        (lambda r: r.update(production_admission=True), "report fields"),
        (lambda r: r.update(deployed_claims_closed=True), "deployed claims"),
        (lambda r: r["execution_scope"]["cases"]["truncated"]["linked_path"].pop(), "execution scope"),
        (lambda r: r["cases"].pop("overlap"), "case inventory"),
        (lambda r: r["producers"]["ccomp"].update(path="/unrelated/ccomp"), "protected compiler binding"),
        (lambda r: r["compiler_processes"][0].update(returncode=False), "preprocess compiler process"),
        (lambda r: r["cases"]["full"]["process"].update(returncode=1), "simulator process"),
        (lambda r: r["cases"]["full"].update(assembly_sha256="0" * 64), "assembly, ELF or simulator bytes"),
    ]
    for change, reason in changes:
        altered = deepcopy(inputs)
        change(altered[0])
        _reject(altered, reason)
    altered = deepcopy(inputs)
    altered[4].pop("truncated")
    _reject(altered, "trace inventory")
    altered = deepcopy(inputs)
    altered[2]["cases"]["short"]["result_address"] += 8
    _reject(altered, "three-case protected report")
    altered = deepcopy(inputs)
    altered[3]["source_sha256"] = "0" * 64
    _reject(altered, "first-slice input")
    path = "tools/toolchain/packet_machine.py"
    inputs[1]["source_closure"][path] = "0" * 64
    _reject(inputs, path)


def _entry() -> None:
    inputs = _fixture()
    changes: list[Callable[[Data], object]] = [
        lambda row: row["entry_binding"].update(raw_bind="STB_GLOBAL"),
        lambda row: row.update(guard_memory_events=False),
        lambda row: row["localized_exports"].pop(),
        lambda row: row.pop("validator"),
        lambda row: row["validator"]["view"].update(perm_write=1),
        lambda row: row["validator"].update(after=row["validator"]["before"]),
    ]
    for change in changes:
        altered = deepcopy(inputs)
        change(altered[0]["cases"]["full"])
        _reject(altered, "full instructions, entry or result")
    counts = inputs[0]["cases"]["full"]["replayed_instructions"]
    counts["lbu"] -= 1
    counts["sb"] += 1
    _reject(inputs, "full instructions, entry or result")


def _proof() -> None:
    inputs = _fixture()
    changes: list[Callable[[Data], object]] = [
        lambda proof: proof.update(rocq_verified=1),
        lambda proof: proof["axioms"].append("assumed_success"),
        lambda proof: proof["theorems"].remove("ReviewedPacket.reviewed_truncated"),
        lambda proof: proof["unit_sha256"].pop("packet_history_review.v"),
        lambda proof: proof["unit_sha256"].update({"ReviewedPacket.v": proof["unit_sha256"]["ObservedPacket.v"]}),
    ]
    for change in changes:
        altered = deepcopy(inputs)
        change(altered[0]["rocq"])
        _reject(altered, "theorem, assumption or projection inventory")
    inputs[5]["rocq"]["unit_sha256"].clear()
    _reject(inputs, "theorem, assumption or projection inventory")


def _rebind(inputs: Inputs, before: str, after: str, reason: str) -> None:
    """Refresh the process and normalized trace so semantic controls must reject the new effect."""
    altered = deepcopy(inputs)
    logs = altered[4]
    row = altered[0]["cases"]["full"]
    process = row["process"]
    split = process["stdout_bytes"]
    raw = logs["full"]
    ensure(len(before) == len(after) and raw.count(before.encode()) == 1, f"ambiguous history effect {before}")
    logs["full"] = changed = raw.replace(before.encode(), after.encode())
    row["log_sha256"] = process["log_sha256"] = digest_bytes(changed)
    process["stdout_sha256"] = digest_bytes(changed[:split])
    row["normalized_trace_digest"] = trace.digest(trace.normalize_commit(changed[:split].decode().splitlines()))
    _reject(altered, reason)


def _effects() -> None:
    inputs = _fixture()
    row = inputs[0]["cases"]["full"]
    result = row["result_address"]
    write = f"W {result + 48:016X} 4 0 0000000"
    for old, new in (("1", "0"), ("0", "1")):
        _rebind(inputs, write + old, write + new, "result store")
    read = f"R {result:016X} 4 0 0000000"
    _rebind(inputs, read + "1", read + "0", "caller readback")
    save = f"{result - 136 - 8:016X} 8 1 "
    sentry = caller._DEVELOPMENT_PCC | caller._BACKWARD | row["resume_pc"]
    _rebind(inputs, f"W {save}{sentry:016X}", f"W {save}{sentry ^ 8:016X}", "tagged stack address or source")
    reloads = [f"R {save}{value:016X}\nX 1 1 {value:016X}" for value in (sentry, sentry ^ 8)]
    _rebind(inputs, reloads[0], reloads[1], "reload differs from a live spill")
    lines = inputs[4]["full"].decode().splitlines()
    index = max(i for i, line in enumerate(lines) if line == f"R {result - 4:016X} 1 0 10")
    # Preserve the cursor, address, byte and register tag. Change the authority on the second payload read.
    before = "\n".join(lines[index - 2:index + 1])
    prefix, bits = lines[index - 2].rsplit(" ", 1)
    lines[index - 2] = f"{prefix} {int(bits, 16) ^ (1 << 59):016X}"
    _rebind(inputs, before, "\n".join(lines[index - 2:index + 1]), "lacks its argument authority")


def _execution() -> None:
    inputs = _fixture()
    _rebind(inputs, "X 4 1 C800000000000000", "X 4 0 C800000000000000", "effects differ for cmove")
    _rebind(inputs, "X 5 0 0000000080008000", "X 5 0 0000000080008001", "effects differ for slli")
    _rebind(inputs, "X 31 1 C800000080008000", "X 31 1 4800000080008000", "effects differ for csetaddr")
    # Reverse the caller's last conditional branch, leaving the original successful path intact.
    pc = asm.TEXT_BASE + 80
    branches = [f"{pc:016X} {dialect.encode(op, [10, 0, pc + 28], pc):08X}" for op in ("beq", "bne")]
    _rebind(inputs, branches[0], branches[1], "replay PC or effects")


def cases() -> list[Case]:
    return [
        Case("protected history inventory, toolchain, claims and cross-report bindings", _identity),
        Case("protected history entry, scalar execution counts and validator results", _entry),
        Case("protected history theorem types, units and assumption inventory", _proof),
        Case("protected history rehashed spills, payload access, publication and caller readback", _effects),
        Case("protected history rehashed root, arithmetic, capability and control effects", _execution),
    ]
