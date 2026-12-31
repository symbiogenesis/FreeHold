# SPDX-License-Identifier: Apache-2.0
"""Mutate the [compiler instance](../vos/holdfast_clight_instance.py#verify_instance) and the evidence it joins."""

import gzip
import json
from copy import deepcopy

from tests.harness import Case, ensure
from tests.test_holdfast_clight_header import Inputs, _refuse
from vos import (
    holdfast_clight_header,
    holdfast_clight_instance,
    holdfast_handoff_census,
    holdfast_pin,
)
from vos.corpus import find_root
from vos.holdfast_clight import _canonical
from vos.jsonutil import unique_object
from vos.receipts import digest_bytes
from vos.retained_evidence import read_record


def _fixture() -> Inputs:
    root = find_root() / holdfast_pin.EVIDENCE_REL / "holdfast-q25ba-36bfa91-20261227"
    return (
        json.loads(read_record(root / "packet-header.json"), object_pairs_hook=unique_object),
        json.loads(read_record(root / "packet-decision.json"), object_pairs_hook=unique_object),
        json.loads(gzip.decompress(read_record(root / "verifiedos-handoff.json.gz")), object_pairs_hook=unique_object),
        gzip.decompress(read_record(root / "first_slice.light.c.gz")),
    )


def _compiler() -> None:
    inputs = _fixture()
    holdfast_clight_header.verify_header(*inputs)
    report, decision, handoff, dump = inputs
    current = deepcopy(handoff)
    current["git_revision"] = holdfast_handoff_census.PACKET_EXECUTION_REVISION
    _refuse((report, decision, current, dump), "source solver_ledger.py")
    current["source_closure"].update(holdfast_handoff_census.PACKET_EXECUTION_SOURCES)
    _refuse((report, decision, current, dump), "header source closure")
    current["git_revision"] = holdfast_handoff_census.SCHEDULE_REVISION
    current["source_closure"].update(holdfast_handoff_census.SCHEDULE_SOURCES)
    _refuse((report, decision, current, dump), "header source closure")
    for name in ("packet_clight.py", "packet_clight_instance.py", "solver_ledger.py"):
        changed = deepcopy(current)
        key = f"tools/toolchain/{name}"
        changed["source_closure"][key] = holdfast_handoff_census.HANDOFF_SOURCES[key]
        _refuse((report, decision, changed, dump), f"source {name}")
    for name in ("PacketProgram.ml", "PacketClightInstance.v", "PacketClightOperations.v", "packet_clight_instance.py"):
        changed = deepcopy(handoff)
        changed["source_closure"][f"tools/toolchain/{name}"] = "0" * 64
        _refuse((report, decision, changed, dump), f"source {name}")
    _refuse(({**report, "scope": "holdfast-packet-clight-header"}, decision, handoff, dump), "decision replay")
    _refuse(({**report, "premises": decision["premises"]}, decision, handoff, dump), "premises")
    changed, prior = deepcopy((report, decision))
    for part in changed, prior:
        part["rocq"]["rocq_version"] = "The Rocq Prover, version 9.3.0\ncompiled with OCaml 5.4.1"
    _refuse((changed, prior, handoff, dump), "instance proof switch")
    changed, prior, replaced = deepcopy((report, decision, handoff))
    replaced["source_closure"]["tools/opam/rocq.lock"] = "0" * 64
    for part in changed, prior:
        part["source_closure_sha256"] = digest_bytes(_canonical(replaced["source_closure"]))
    _refuse((changed, prior, replaced, dump), "instance proof lock")
    altered = deepcopy(report)
    altered["rocq"]["compiler_sources_sha256"]["common/Events.v"] = "0" * 64
    altered["instance"]["specialized_events_sha256"] = "0" * 64
    _refuse((altered, decision, handoff, dump), "decision replay")
    decision["rocq"]["compiler_sources_sha256"]["common/Events.v"] = report["instance"]["specialized_events_sha256"]
    _refuse(inputs, "original Events source")


def _context() -> None:
    report, decision, handoff, dump = _fixture()
    for section, theorem, refusal in (
        ("execution", "checksum_call", "decision replay"), ("decision", "checksum_rejection", "decision replay"),
        ("header", "header_to_decision", "header execution"), ("guards", "guard_execution", "guards execution"),
        ("rejections", "rejection_execution", "rejection execution"), ("publication", "framing_to_success", "publication"),
        ("operation_coverage", "required_laws", "operation coverage"), ("entry", "guarded_validator", "entry memory"),
        ("operation_model", "installed_operations", "operation model"), ("program", "observed_validator", "program proof"),
        ("instance", "instance_validator", "specialized instance"),
    ):
        changed = deepcopy(report)
        changed[section]["theorem_assumptions"][theorem].append("compcert.common.Events.external_functions_sem")
        _refuse((changed, decision, handoff, dump), refusal)
    for key in ("context_axioms", "checked_modules"):
        changed = deepcopy(report)
        changed["header"][key].pop()
        _refuse((changed, decision, handoff, dump), "header execution")
    report["instance"]["theorem_assumptions"]["exact_execution"].clear()
    _refuse((report, decision, handoff, dump), "specialized instance")


def _program() -> None:
    report, decision, handoff, dump = _fixture()
    program = report["program"]
    body = "\n".join(program["nodes"]) + "\n"
    for old, new in (
        ("#7:i32", "#6:i32"), ("function 94 48", "function 94 47"),
        ("invoke 128 #81", "invoke 128 #50"), ("seq\n", "seq\nskip\n"),
        ("__vos_typed_55_11", "__vos_typed_55_10"),
    ):
        changed = body.replace(old, new, 1)
        ensure(changed != body, f"missing program fixture {old}")
        updated = {**program, "nodes": changed.splitlines(), "nodes_sha256": digest_bytes(changed.encode("ascii"))}
        _refuse(({**report, "program": updated}, decision, handoff, dump), "complete program")
    nodes = program["nodes"]
    nodes[0:2] = ["\n".join(nodes[:2])]
    _refuse((report, decision, handoff, dump), "program node boundaries")


def _cross_check() -> None:
    report, _, _, dump = _fixture()
    nodes = report["program"]["nodes"]
    rows = report["operation_coverage"]["rows"]
    redirected = dump.replace(b"ComputePacketChecksum\n", b"holdfast_span_read\n", 1)
    ensure(redirected != dump, "missing printed checksum call")
    substitution = {**rows[0], "clight_signature": "u8(u8)"}
    for program, inventory, refusal in (
        (redirected, rows, "program calls"), (dump, [substitution, *rows[1:]], "program builtin"),
    ):
        try:
            holdfast_clight_instance._instructions(nodes, inventory, program)
        except ValueError as error:
            ensure(refusal in str(error), f"wrong cross-check refusal at {error}")
        else:
            raise AssertionError(f"accepted mismatched {refusal}")


def _instructions() -> None:
    report, decision, handoff, dump = _fixture()
    for number, substitute in (
        ("77_1", "Pointer false"), ("50_1", "Pointer true"), ("55_11", "Write Mint32"),
        ("50_7", "Read Mint32"), ("94_44", "Word32 false"),
        ("94_147", "Pointer false"), ("94_153", "Pointer true"),
    ):
        changed = deepcopy(report)
        instructions = changed["operation_model"]["instructions"]
        key = f"__vos_typed_{number}"
        ensure(instructions[key] != substitute, f"unchanged instruction {key}")
        instructions[key] = substitute
        changed["instance"]["instructions_sha256"] = digest_bytes(_canonical(instructions))
        _refuse((changed, decision, handoff, dump), "operation model")
    for section in ("program", "operation_model", "instance"):
        report[section]["rows_sha256"] = "0" * 64
    _refuse((report, decision, handoff, dump), "program proof")


def _scope() -> None:
    report, decision, handoff, dump = _fixture()
    for section, refusal in (
        ("entry", "entry memory"), ("program", "program proof"),
        ("operation_model", "operation model"), ("instance", "specialized instance"),
    ):
        original = report[section]
        controls = {name: not value for name, value in original.items() if isinstance(value, bool)}
        for field, value in {**controls, "statement_sha256": {}, "unit_sha256": {}}.items():
            changed = {**report, section: {**original, field: value}}
            _refuse((changed, decision, handoff, dump), refusal)
    for field, value in (
        ("discharged", 313), ("replaced_assumptions", []), ("definitions_sha256", "0" * 64),
        ("instructions_sha256", "0" * 64), ("rows_sha256", "0" * 64),
    ):
        changed = {**report, "instance": {**report["instance"], field: value}}
        _refuse((changed, decision, handoff, dump), "specialized instance")


def cases() -> list[Case]:
    return [
        Case("Clight instance replaces precisely the reviewed compiler definitions", _compiler),
        Case("Clight instance binds all checked modules and reduced assumption sets", _context),
        Case("Clight rejects altered whole-program nodes even with a fresh digest", _program),
        Case("Clight binds private call targets and builtin signatures to the stock dump", _cross_check),
        Case("Clight rejects substituted dispatch instructions across matching receipts", _instructions),
        Case("Clight instance retains all controls and the limits on installed evidence", _scope),
    ]
