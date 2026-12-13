# SPDX-License-Identifier: Apache-2.0
"""Check interval accounting and independently replay the retained scalar trace."""

import copy
import gzip
import hashlib
import json
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from io import StringIO
from pathlib import Path
from typing import Any
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure
from vos import asm, copy_notification, copy_service, corpus, image
from vos.cli import ring_measurement as cli
from vos.retained_evidence import read_record
from vos.ring import DECLARATION
from vos.ring_measurement import analyze, project_scalar
from vos.ring_trace import (
    CompletedTake,
    CopyRingInputs,
    CopyRingLayout,
    CopySubmitSites,
    DrainObservation,
    SubmittedRequest,
    TakeObservation,
    observe_bound_copy_ring,
    observe_copy_ring,
)

LAYOUT = CopyRingLayout(0x1000, 0x2000, 1, 0x3000,
                        range(0x10, 0x18, 4), range(0x20, 0x24, 4),
                        range(0x30, 0x40, 4), (0x34, 0x38), range(0x50, 0x60, 4),
                        0x4000, 0x4008, 0x48)
SUBMIT_LAYOUT = replace(LAYOUT, submit=range(0x90, 0xA8, 4),
                        submit_sites=CopySubmitSites((0x94, 0x98, 0x9C, 0xA0), 0xA4))
type Effect = tuple[int, str]


def _store(address: int, value: int, width: int = 1) -> str:
    return f"W {address:016X} {width} 0 {value:0{width * 2}X}"


def _trace(effects: list[Effect]) -> list[str]:
    return [line
            for order, (pc, effect) in enumerate(effects)
            for line in (f"I {order} {pc:016X} 00000013", effect) if line]


def _reset() -> list[Effect]:
    return [(0x10, _store(LAYOUT.ring_base, 0)),
            (0x14, _store(LAYOUT.ring_base + 1, 0))]


def _take_reads(head: int, tail: int) -> list[Effect]:
    return [(0x30, ""), (0x34, f"R {LAYOUT.ring_base:016X} 1 0 {head:02X}"),
            (0x38, f"R {LAYOUT.ring_base + 1:016X} 1 0 {tail:02X}")]


def _take(head: int, tail: int, request: int, length: int) -> list[Effect]:
    return [*_take_reads(head, tail), (0x50, _store(LAYOUT.length_output, length, 8)),
            (0x54, _store(LAYOUT.request_output, request, 4)),
            (0x3C, _store(LAYOUT.ring_base + 1, (tail + 1) % 4)), (0x40, "")]


def _submit(request: int, operation: int, length: int, next_head: int | None) -> list[Effect]:
    effects = [(0x90, ""), (0x94, _store(0x6020, 1, 4)), (0x98, _store(0x6024, request, 4)),
               (0x9C, _store(0x6028, operation, 4)), (0xA0, _store(0x6040, length, 8))]
    if next_head is not None:
        effects.append((0xA4, _store(LAYOUT.ring_base, next_head)))
    return [*effects, (0xA8, "")]


def _submission_accounting() -> None:
    checkpoint = (LAYOUT.drain_checkpoint, "")
    terminal = (0x84, _store(LAYOUT.tohost, 1, 8))
    effects = [*_reset(), *_submit(7, 0, 5, 1), *_submit(42, 2, 9, None), checkpoint,
               *_submit(8, 1, 0, 2), *_take(2, 0, 7, 5), checkpoint,
               *_take(2, 1, 8, 0), *_submit(7, 2, 1, 3), terminal]
    result = observe_copy_ring(_trace(effects), SUBMIT_LAYOUT, capacity=2, span=4)
    first = SubmittedRequest(7, 1, 7, 0, 5)
    second = SubmittedRequest(21, 1, 8, 1, 0)
    outstanding = SubmittedRequest(43, 1, 7, 2, 1)
    ensure(result.submissions == (first, second, outstanding),
           "refused submits must be omitted, and reuse needs a new publication identity")
    ensure(result.drains[0].completed == ()
           and result.drains[1].completed == (CompletedTake(7, 5, first),),
           "queue accounting must preserve FIFO attribution across the first checkpoint")
    ensure(tuple(take.completion for take in result.trailing_takes) == (CompletedTake(8, 0, second),)
           and result.trailing_queue_high_water == 1,
           "completed and outstanding requests must remain distinct in the trailing interval")


def _submission_refusals() -> None:
    start, generation, request, operation, length, publication, returned = _submit(7, 0, 5, 1)
    terminal = (0x84, _store(LAYOUT.tohost, 1, 8))
    checkpoint = (LAYOUT.drain_checkpoint, "")
    call = [start, generation, request, operation, length, publication, returned]
    controls = [
        ([start, generation, request, operation, publication, returned], "without one complete argument set"),
        ([start, generation, request, operation, returned], "without its argument stores"),
        ([start, generation, request, operation, operation, length, publication, returned],
         "invalid copy submit argument store"),
        ([start, generation, (0x98, _store(0x602C, 7, 4)), operation, length, publication, returned],
         "invalid copy submit argument store"),
        ([start, generation, request, operation, (0xA0, _store(0x6040, 5, 4)), publication, returned],
         "invalid copy submit argument store"),
        ([start, generation, request, operation, length, (0xA4, ""), returned],
         "head store instruction lacks its ring write"),
        ([start, generation, request, operation, length, (0xA4, _store(0x6050, 1)), returned],
         "head store instruction has an invalid ring write"),
        ([start, generation, request, operation, length, publication,
          (0xA4, _store(LAYOUT.ring_base, 2)), returned], "without one complete argument set"),
        ([*call[:-1], *_take_reads(1, 0)], "enters during an active scalar submit"),
        ([*call, *_take(1, 0, 8, 5)], "outputs differ from the oldest published request"),
        ([*call, *_take(1, 0, 7, 6)], "outputs differ from the oldest published request"),
        ([*call, *_submit(8, 1, 3, 2), *_take(2, 0, 8, 3)],
         "outputs differ from the oldest published request"),
    ]
    for effects, refusal in controls:
        captures = _trace([*_reset(), *effects, checkpoint, terminal])
        try:
            observe_copy_ring(captures, SUBMIT_LAYOUT, capacity=2, span=4)
        except ValueError as error:
            ensure(refusal in str(error), f"unexpected submit observation refusal {error}")
            continue
        raise AssertionError(f"invalid submit observation accepted: {refusal}")


def _intervals() -> None:
    head = LAYOUT.ring_base
    send = LAYOUT.send_address
    checkpoint = (LAYOUT.drain_checkpoint, "")
    records = _trace([*_reset(), (0x20, _store(head, 1)), (0x20, _store(head, 2)),
                      (0x80, _store(send, 1, 8)), (0x80, _store(send, 1, 8)),
                      (0x80, _store(send, 2, 8)), *_take(2, 0, 7, 5), checkpoint,
                      *_take_reads(2, 1), (0x40, ""), *_take(2, 1, 8, 0), checkpoint,
                      *_take_reads(2, 2), (0x40, ""), checkpoint, checkpoint,
                      (0x20, _store(head, 3)), (0x20, _store(head, 0)),
                      *_take(0, 2, 9, 1), *_take(0, 3, 7, 3), checkpoint,
                      (0x84, _store(LAYOUT.tohost, 1, 8))])
    result = observe_copy_ring(records, LAYOUT, capacity=2, span=4)
    ensure(result.drains == (
        DrainObservation(14, 2, (TakeObservation(7, 13, 2, 0, CompletedTake(7, 5)),), (4, 5)),
        DrainObservation(26, 1, (TakeObservation(15, 18, 2, 1, None),
                                 TakeObservation(19, 25, 2, 1, CompletedTake(8, 0))), ()),
        DrainObservation(31, 0, (TakeObservation(27, 30, 2, 2, None),), ()),
        DrainObservation(32, 0, (), ()),
        DrainObservation(49, 2, (TakeObservation(35, 41, 0, 2, CompletedTake(9, 1)),
                                 TakeObservation(42, 48, 0, 3, CompletedTake(7, 3))), ()),
    ), "interval peaks, take snapshots, coalesced sends, or index wrap were misread")
    ensure(not result.drains[1].takes[0].empty and result.drains[2].takes[0].empty,
           "an occupied refusal and an empty observation must remain distinguishable")
    ensure(result.drains[1].completed == (CompletedTake(8, 0),),
           "the completed request view must omit the unpublished attempt")
    ensure(tuple(drain.drained_requests for drain in result.drains) == (1, 1, 0, 0, 2),
           "drain counts must be derived from observed completions")
    ensure(tuple(drain.notification_stores for drain in result.drains) == (2, 0, 0, 0, 0),
           "notification counts must be derived from the matching send orders")
    ensure(result.terminal_order == 50, "terminal instruction position was lost")


def _refusals() -> None:
    head = LAYOUT.ring_base
    checkpoint = (LAYOUT.drain_checkpoint, "")
    terminal = (0x84, _store(LAYOUT.tohost, 1, 8))
    valid = _trace([*_reset(), (0x20, _store(head, 1)), *_take(1, 0, 1, 1),
                    checkpoint, terminal])
    controls = [
        ("missing reset", _trace([_reset()[1], checkpoint, terminal])),
        ("overlapping write", _trace([*_reset(), (0x20, _store(head - 1, 0, 2)),
                                      checkpoint, terminal])),
        ("wrong writer", _trace([*_reset(), (0x90, _store(head, 1)), checkpoint, terminal])),
        ("lost publication", _trace([*_reset(), *_take(0, 0, 1, 1), checkpoint, terminal])),
        ("overfull ring", _trace([*_reset(), *((0x20, _store(head, i)) for i in (1, 2, 3)),
                                 checkpoint, terminal])),
        ("nonconsecutive order", [*valid[:2], *valid[4:]]),
        ("missing drain checkpoint", _trace([*_reset(), terminal])),
        ("missing terminal", valid[:-2]),
        ("nonzero HTIF status", _trace([*_reset(), checkpoint, (0x84, _store(LAYOUT.tohost, 3, 8))])),
        ("post-terminal record", [*valid, "I 12 0000000000000088 00000013"]),
    ]
    for name, records in controls:
        try:
            observe_copy_ring(records, LAYOUT, capacity=2, span=4)
        except ValueError:
            continue
        raise AssertionError(f"{name}: invalid observation accepted")


def _trailing_interval() -> None:
    head = LAYOUT.ring_base
    send = LAYOUT.send_address
    records = _trace([*_reset(), (0x20, _store(head, 1)), (0x80, _store(send, 1, 8)),
                      *_take(1, 0, 7, 5), (LAYOUT.drain_checkpoint, ""),
                      (0x20, _store(head, 2)), (0x20, _store(head, 3)),
                      (0x80, _store(send, 1, 8)), (0x80, _store(send, 2, 8)),
                      (0x80, _store(send, 1, 8)), *_take(3, 1, 8, 6),
                      (0x84, _store(LAYOUT.tohost, 1, 8))])
    result = observe_copy_ring(records, LAYOUT, capacity=2, span=4)
    ensure(result.drains == (DrainObservation(11, 1, (TakeObservation(4, 10, 1, 0, CompletedTake(7, 5)),), (3,)),),
           "activity after the checkpoint contributed to the drain")
    ensure(result.trailing_takes == (TakeObservation(17, 23, 3, 1, CompletedTake(8, 6)),),
           "the last drain should leave the trailing take visible")
    ensure(result.trailing_queue_high_water == 2, "the pre-take occupancy peak was lost")
    ensure(result.trailing_notification_orders == (14, 16), "the trailing paired sends were lost or misattributed")
    ensure(result.terminal_order == 24, "terminal order did not cover the trailing interval")

    quiet_tail = _trace([*_reset(), (0x20, _store(head, 1)), (LAYOUT.drain_checkpoint, ""),
                         (0x84, _store(LAYOUT.tohost, 1, 8))])
    result = observe_copy_ring(quiet_tail, LAYOUT, capacity=2, span=4)
    ensure(result.trailing_queue_high_water == 1, "the checkpoint occupancy did not carry into the quiet tail")


def _drain_clock() -> None:
    layout = replace(LAYOUT, drain_clock_address=0x5000)
    checkpoint = layout.drain_checkpoint
    terminal = (0x84, _store(layout.tohost, 1, 8))
    zero = "R 0000000000005000 8 0 0000000000000000"
    later = "R 0000000000005000 8 0 0000000000000017"
    effects = [*_reset(), (checkpoint, zero), (0x20, _store(layout.ring_base, 1)),
               *_take(1, 0, 8, 6), (checkpoint, later), terminal]
    result = observe_copy_ring(_trace(effects), layout, capacity=2, span=4)
    ensure(tuple(drain.clock_tick for drain in result.drains) == (0, 23),
           "clock samples must retain their exact values independently of trace order")
    ensure(tuple(drain.drained_requests for drain in result.drains) == (0, 1),
           "clock samples must retain each drain's queue accounting")

    controls = [
        ([(checkpoint, "")], "lacks its clock read"),
        ([(checkpoint + 4, later), (checkpoint, "")], "lacks its clock read"),
        ([(checkpoint, later.replace("5000", "5008"))], "requires one exact untagged clock read"),
        ([(checkpoint, "R 0000000000005000 4 0 00000017")], "requires one exact untagged clock read"),
        ([(checkpoint, later.replace(" 0 ", " 1 "))], "requires one exact untagged clock read"),
        ([(checkpoint, _store(0x5000, 23, 8))], "requires one exact untagged clock read"),
        ([(checkpoint, later), (checkpoint, later)], "do not strictly increase"),
        ([(checkpoint, later), (checkpoint, zero)], "do not strictly increase"),
    ]
    records = _trace([*_reset(), (checkpoint, later), terminal])
    controls_by_trace = [(_trace([*_reset(), *samples, terminal]), refusal) for samples, refusal in controls]
    controls_by_trace.append(([*records[:-2], later, *records[-2:]], "requires one exact untagged clock read"))
    for candidate, refusal in controls_by_trace:
        try:
            observe_copy_ring(candidate, layout, capacity=2, span=4)
        except ValueError as error:
            ensure(refusal in str(error), f"unexpected drain clock refusal {error}")
            continue
        raise AssertionError(f"invalid drain clock sample accepted: {refusal}")


def _bound_elf() -> bytes:
    sections, symbols, entry = asm.Assembler(".text\n" + "nop\n" * 40 + ".data\n.space 0x3010\n",
                                               text_base=0x10, data_base=0x1000).assemble()
    with tempfile.TemporaryDirectory(prefix="vos-ring-elf-") as directory:
        path = Path(directory) / "ring.elf"
        image.write_elf(path, sections, symbols, entry)
        return path.read_bytes()


def _bound_inputs() -> None:
    layout = replace(SUBMIT_LAYOUT, send_address=0x5000)
    elf = _bound_elf()
    effects = [*_reset(), *_submit(7, 0, 5, 1), *_take(1, 0, 7, 5),
               (0x80, _store(layout.send_address, 1, 8)), (layout.drain_checkpoint, ""),
               (0x84, _store(layout.tohost, 1, 8))]
    raw = "\n".join(_trace(effects)).encode()
    expected = CopyRingInputs(hashlib.sha256(elf).hexdigest(), hashlib.sha256(raw).hexdigest(),
                              layout, capacity=2, span=4)
    result = observe_bound_copy_ring(elf, raw, expected)
    submission = SubmittedRequest(7, 1, 7, 0, 5)
    take = TakeObservation(9, 15, 1, 0, CompletedTake(7, 5, submission))
    ensure(result.drains == (DrainObservation(17, 1, (take,), (16,)),),
           "image-bound observation disagrees with the assembled control")

    changed_word = raw.replace(b"0000000000000090 00000013", b"0000000000000090 00000093", 1)
    wrong_index = raw.replace(b"R 0000000000001000 1 0 01", b"R 0000000000001000 1 0 00", 1)
    wrong_length = raw.replace(b"W 0000000000006040 8 0 0000000000000005",
                               b"W 0000000000006040 8 0 0000000000000009", 1)
    wrong_entry = raw.replace(b"0000000000000010 00000013", b"0000000000000014 00000013", 1)
    outside_text = raw.replace(b"0000000000000084 00000013", b"0000000000000100 00000013", 1)
    controls = [
        (elf + b"x", raw, expected, "ELF differs from its expected digest"),
        (elf, changed_word, expected, "raw scalar trace differs"),
        (elf, changed_word, replace(expected, raw_trace_sha256=hashlib.sha256(changed_word).hexdigest()),
         "instruction word differs from ELF text"),
        (elf, wrong_index, replace(expected, raw_trace_sha256=hashlib.sha256(wrong_index).hexdigest()),
         "index read differs from its ordered ring snapshot"),
        (elf, wrong_length, replace(expected, raw_trace_sha256=hashlib.sha256(wrong_length).hexdigest()),
         "outputs differ from the oldest published request"),
        (elf, wrong_entry, replace(expected, raw_trace_sha256=hashlib.sha256(wrong_entry).hexdigest()),
         "starts outside the ELF entry"),
        (elf, outside_text, replace(expected, raw_trace_sha256=hashlib.sha256(outside_text).hexdigest()),
         "instruction is outside aligned ELF text"),
        (elf, raw, replace(expected, layout=replace(layout, take_snapshot=layout.submit)),
         "disjoint aligned loaded code"),
        (elf, raw, replace(expected, layout=replace(layout, take_index_loads=(0x38, 0x34))),
         "require ordered sites within the adapter"),
        (elf, raw, replace(expected, layout=replace(
            layout, submit_sites=CopySubmitSites((0xA0, 0x9C, 0x98, 0x94), 0xA4))),
         "require ordered sites within the adapter"),
        (elf, raw, replace(expected, layout=replace(layout, drain_checkpoint=0x1000)),
         "checkpoints require aligned loaded instructions"),
        (elf, raw, replace(expected, layout=replace(layout, request_output=0x6000)),
         "aligned loaded writable extents"),
        (elf, raw, replace(expected, layout=replace(layout, send_address=0x2000)),
         "MMIO outside loaded extents"),
        (elf, raw, replace(expected, layout=replace(layout, drain_clock_address=0x2000)),
         "clock word overlaps loaded extents"),
        (elf, raw, replace(expected, layout=replace(layout, drain_clock_address=0x5000)),
         "overlapping copy observation addresses"),
    ]
    for candidate_elf, candidate_trace, descriptor, refusal in controls:
        try:
            observe_bound_copy_ring(candidate_elf, candidate_trace, descriptor)
        except ValueError as error:
            ensure(refusal in str(error), f"unexpected image-bound refusal {error}")
            continue
        raise AssertionError(f"image-bound observation omitted refusal {refusal!r}")


def _capture_projection() -> None:
    root = corpus.find_root()
    elf = _bound_elf()
    layout = replace(SUBMIT_LAYOUT, send_address=0x5000, drain_clock_address=0x6000)
    checkpoint = layout.drain_checkpoint
    terminal = (0x84, _store(layout.tohost, 1, 8))
    effects = [*_reset(), *_submit(7, 0, 5, 1), *_take(1, 0, 7, 5),
               (0x80, _store(layout.send_address, 1, 8)),
               (checkpoint, "R 0000000000006000 8 0 0000000000000014"),
               *_submit(7, 1, 6, 2), *_take(2, 1, 7, 6),
               (checkpoint, "R 0000000000006000 8 0 000000000000002D"), terminal]
    raw = "\n".join(_trace(effects)).encode()
    drains = [order for order, (pc, _) in enumerate(effects) if pc == checkpoint]
    publications = [order for order, (pc, _) in enumerate(effects) if pc == 0xA4]
    request = {"validation_cost": 2, "device_service_bound": 3,
               "cancellation_cleanup_cost": 0, "completion_publication_cost": 1,
               "segment_count": 1, "notifications": 1}
    bindings = {
        "elf_sha256": hashlib.sha256(elf).hexdigest(),
        "raw_trace_sha256": hashlib.sha256(raw).hexdigest(),
        "declaration_sha256": hashlib.sha256((root / DECLARATION).read_bytes()).hexdigest(),
    }
    evidence = {
        "schema_version": 1,
        **bindings,
        "ring_id": "fixture",
        "layout": {"ring_base": layout.ring_base, "send_address": layout.send_address,
                   "notification_identity": layout.notification_identity, "tohost": layout.tohost,
                   "initialize": [layout.initialize.start, layout.initialize.stop],
                   "submit": [layout.submit.start, layout.submit.stop],
                   "take": [layout.take.start, layout.take.stop],
                   "take_index_loads": layout.take_index_loads,
                   "take_snapshot": [layout.take_snapshot.start, layout.take_snapshot.stop],
                   "length_output": layout.length_output, "request_output": layout.request_output,
                   "drain_checkpoint": checkpoint, "drain_clock_address": layout.drain_clock_address,
                   "submit_stores": [0x94, 0x98, 0x9C, 0xA0], "submit_head_store": 0xA4},
    }
    charges: dict[str, Any] = {
        "schema_version": 1,
        **bindings,
        "cost_unit": "declaration_units",
        "activations": [{"trace_order": drains[0], "activation_overhead_cost": 7,
                         "requests": [{"publication_order": publications[0], **request}]},
                        {"trace_order": drains[1], "activation_overhead_cost": 9,
                         "requests": [{"publication_order": publications[1], **request,
                                       "validation_cost": 100}]}],
    }

    def encode(costs: dict[str, Any], **overrides: str) -> tuple[bytes, bytes]:
        charge_bytes = json.dumps(costs).encode()
        descriptor = {**evidence, "charge_evidence_sha256": hashlib.sha256(charge_bytes).hexdigest(),
                      **overrides}
        return json.dumps(descriptor).encode(), charge_bytes

    result = project_scalar(*encode(charges), elf, raw, root)
    ensure(result["ring"] == {
        "ring_id": "fixture",
        "world": "ring_reference",
        "activations": [
            {"tick": 20, "queue_high_water": 1, "notifications": 1, "activation_overhead_cost": 7,
             "requests": [{**request, "operation": "read_extent", "payload_bytes": 5}]},
            {"tick": 45, "queue_high_water": 1, "notifications": 0, "activation_overhead_cost": 9,
             "requests": [{**request, "operation": "write_extent", "payload_bytes": 6,
                           "validation_cost": 100}]},
        ],
    }, "projection changed the exact trace observations or independent charges")
    identity = {"roster_revision": "a" * 40, "image_sha256": bindings["elf_sha256"],
                "composition_sha256": "b" * 64}
    capture = json.dumps({
        "schema_version": 1, "complete": True, "identity": identity,
        "window": {"start_tick": 0, "end_tick": 50, "tick_hz": 10},
        "cost_unit": result["cost_unit"], "declaration_sha256": result["declaration_sha256"],
        "rings": [result["ring"]],
    }).encode()
    expected = json.dumps({**identity, "capture_sha256": hashlib.sha256(capture).hexdigest()}).encode()
    analysis = analyze(capture, expected, root)
    ensure(analysis.verdict == "exceeds_limits" and len(analysis.findings) == 1
           and "validation_cost: observed 100" in analysis.findings[0],
           "the existing analyzer must see a supplied cost excess in the projected ring")

    missing = copy.deepcopy(charges)
    missing["activations"][1]["requests"].clear()
    extra = copy.deepcopy(charges)
    extra["activations"].append(extra["activations"][1])
    repeated = copy.deepcopy(charges)
    repeated["activations"][1]["requests"][0]["publication_order"] = publications[0]
    wrong_drain = copy.deepcopy(charges)
    wrong_drain["activations"][1]["trace_order"] = drains[0]
    malformed = copy.deepcopy(charges)
    malformed["activations"][1]["requests"][0]["validation_cost"] = True
    fractional = copy.deepcopy(charges)
    fractional["activations"][1]["activation_overhead_cost"] = 9.0
    trailing = "\n".join(_trace([*effects[:-1], *_submit(8, 1, 6, 3), terminal])).encode()
    trailing_digest = hashlib.sha256(trailing).hexdigest()
    stale_declaration = "0" * 64
    for inputs, traced, reason in (
        (encode(missing), raw, "request charge count"),
        (encode(extra), raw, "activation charge count"),
        (encode(repeated), raw, "submission publication"),
        (encode(wrong_drain), raw, "observed drain checkpoint"),
        (encode(malformed), raw, "expected nonnegative integer"),
        (encode(fractional), raw, "floating-point"),
        (encode(charges, charge_evidence_sha256="0" * 64), raw, "does not bind the supplied charge evidence"),
        (encode({**charges, "elf_sha256": "0" * 64}), raw, "charge evidence has a different elf_sha256"),
        (encode({**charges, "declaration_sha256": stale_declaration}, declaration_sha256=stale_declaration),
         raw, "does not bind the current ring"),
        (encode(charges), trailing, "raw scalar trace differs"),
        (encode({**charges, "raw_trace_sha256": trailing_digest}, raw_trace_sha256=trailing_digest),
         trailing, "activity or outstanding work"),
    ):
        try:
            project_scalar(*inputs, elf, traced, root)
        except ValueError as error:
            ensure(reason in str(error), f"unexpected scalar projection refusal {error}")
            continue
        raise AssertionError(f"scalar projection omitted refusal {reason!r}")

    with tempfile.TemporaryDirectory(prefix="vos-ring-projection-") as directory:
        evidence_path = Path(directory) / "evidence.json"
        charges_path = Path(directory) / "charges.json"
        elf_path = Path(directory) / "ring.elf"
        trace_path = Path(directory) / "trace.log"
        descriptor, charge_bytes = encode(charges)
        evidence_path.write_bytes(descriptor)
        charges_path.write_bytes(charge_bytes)
        elf_path.write_bytes(elf)
        trace_path.write_bytes(raw)
        args = ["--project-scalar", str(evidence_path), "--charges", str(charges_path),
                "--elf", str(elf_path), "--trace", str(trace_path)]
        read_bytes = Path.read_bytes

        def read_small_input(path: Path) -> bytes:
            if path == trace_path:
                raise AssertionError("the raw trace must be streamed")
            return read_bytes(path)

        stdout, stderr = StringIO(), StringIO()
        with patch.object(Path, "read_bytes", read_small_input), redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli.main(args)
        ensure(code == 0 and json.loads(stdout.getvalue()) == result and not stderr.getvalue(),
               "the public command must emit the bound projection")

        cutoff = "\n".join(_trace(effects[:-1])).encode()
        cutoff_digest = hashlib.sha256(cutoff).hexdigest()
        controls = (
            (raw + b"\nlate non-commit output\n", encode(charges), "raw scalar trace differs"),
            (trailing, encode(charges), "raw scalar trace differs"),
            (cutoff, encode({**charges, "raw_trace_sha256": cutoff_digest}, raw_trace_sha256=cutoff_digest),
             "completed drain and terminal write"),
        )
        for traced, (descriptor, charge_bytes), refusal in controls:
            trace_path.write_bytes(traced)
            evidence_path.write_bytes(descriptor)
            charges_path.write_bytes(charge_bytes)
            stdout, stderr = StringIO(), StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = cli.main(args)
            ensure(code == 2 and not stdout.getvalue() and refusal in stderr.getvalue(),
                   f"the public command must withhold the projection: {refusal}")


def _split_loads() -> None:
    layout = replace(LAYOUT, send_address=0x5000)
    nop = bytes.fromhex("13000000")
    sections = [
        image.Section(".caller", 0x10, bytearray(nop * 16), executable=True),
        image.Section(".snapshot", 0x50, bytearray(nop * 4), executable=True),
        image.Section(".exit", 0x80, bytearray(nop * 2), executable=True),
        image.Section(".ring", 0x1000, bytearray(2), writable=True),
        image.Section(".constant", 0x2000, bytearray(8)),
        image.Section(".terminal", 0x3000, bytearray(8), writable=True),
        image.Section(".outputs", 0x4000, bytearray(12), writable=True),
    ]
    effects = [*_reset(), (0x20, _store(layout.ring_base, 1)), *_take(1, 0, 7, 9),
               (0x80, _store(layout.send_address, 1, 8)), (layout.drain_checkpoint, ""),
               (0x84, _store(layout.tohost, 1, 8))]
    raw = "\n".join(_trace(effects)).encode()
    with tempfile.TemporaryDirectory(prefix="vos-ring-fixed-elf-") as directory:
        path = Path(directory) / "ring.elf"
        image.write_elf(path, list(reversed(sections)), {}, 0x10)
        elf = path.read_bytes()
        image.write_elf(path, [*sections, image.Section(".overlap", 0x54, bytearray(nop))], {}, 0x10)
        overlapping_elf = path.read_bytes()

    expected = CopyRingInputs(hashlib.sha256(elf).hexdigest(), hashlib.sha256(raw).hexdigest(),
                              layout, capacity=2, span=4)
    result = observe_bound_copy_ring(elf, raw, expected)
    ensure(result.drains == (DrainObservation(11, 1, (TakeObservation(3, 9, 1, 0, CompletedTake(7, 9)),), (10,)),),
           "split executable and writable loads changed the ring observations")
    controls = [
        (elf, replace(layout, take_snapshot=range(0x4C, 0x58, 4)), "aligned loaded code extents"),
        (elf, replace(layout, take_snapshot=range(0x2000, 0x2004, 4)), "aligned loaded code extents"),
        (elf, replace(layout, request_output=0x2000), "aligned loaded writable extents"),
        (elf, replace(layout, send_address=0x2000), "MMIO outside loaded extents"),
        (overlapping_elf, layout, "ELF load segments overlap"),
    ]
    for candidate, candidate_layout, refusal in controls:
        descriptor = replace(expected, elf_sha256=hashlib.sha256(candidate).hexdigest(), layout=candidate_layout)
        try:
            observe_bound_copy_ring(candidate, raw, descriptor)
        except ValueError as error:
            ensure(refusal in str(error), f"unexpected split-load refusal {error}")
            continue
        raise AssertionError(f"split-load observation omitted refusal {refusal!r}")


def _retained_inputs() -> tuple[bytes, CopyRingInputs, str, int]:
    root = TOOLS.parent
    retained = root / "docs/implementation/retained-evidence"
    runtime = retained / "holdfast-q25bb-standalone-runtime-20261125"
    envelope = retained / "holdfast-q25bb-target-envelope-20261126"
    report = json.loads(read_record(runtime / "report.json"))
    envelope_report = json.loads(read_record(envelope / "archived-notification-envelope.json"))
    ensure(envelope_report["elf_sha256"] == report["elf_sha256"],
           "layout and trace describe different executable images")
    ensure(envelope_report["raw_log_sha256"] == report["raw_log_sha256"],
           "layout and trace describe different raw logs")
    stores = [segment for segment in envelope_report["load_segments"] if segment["flags"] & 2]
    ensure(len(stores) == 1, "retained harness requires a single writable load segment")
    # The first object in the harness's separately placed data section is its
    # aligned notification ring. The runtime report records actual adapter PCs.
    symbols = report["assembled_member_ranges"]["src/atomic_target.s"]["vos_copy_symbols"]
    bounds = {name: int(address, 16) for name, address in symbols.items()}
    compiled = report["assembled_member_ranges"]["compiled C"]["vos_copy_symbols"]
    send, _, _ = copy_notification.layout(root)
    # Lay out the retained caller's generated data declarations at the image's
    # bound writable segment. Output addresses come from the declared labels.
    data = copy_notification.controls(root).split("\n.data\n", 1)[1]
    _, labels, _ = asm.Assembler(".data\n" + data, data_base=int(stores[0]["address"], 16)).assemble()
    submit = bounds["vos_copy_submit"]
    take = bounds["vos_copy_take"]
    # The load pair follows the entry and fence sequence, and the submit
    # stores spill the scalar request arguments at their fixed ABI offsets in
    # [the target adapter](../../components/copy-service/src/atomic_target.s).
    layout = CopyRingLayout(
        labels["notification_ring"][1], send, 1, int(envelope_report["htif_address"], 16),
        range(bounds["vos_copy_init_generation"], bounds["vos_copy_init_refuse"], 4),
        range(submit, bounds["vos_copy_submit_return"], 4),
        range(take, bounds["vos_copy_take_return"], 4), (take + 24, take + 28),
        range(int(compiled["vos_copy_take_snapshot"], 16), int(compiled["vos_copy_target_ring_bytes"], 16), 4),
        labels["notification_length"][1], labels["notification_request"][1],
        bounds["vos_copy_take_return"],
        CopySubmitSites((submit + 24, submit + 28, submit + 32, submit + 44), submit + 100),
    )
    raw = gzip.decompress((runtime / "standalone-notification.log.gz").read_bytes())
    ensure(hashlib.sha256(raw).hexdigest() == report["raw_log_sha256"], "retained raw trace drift")
    config = copy_service.configuration(root)
    summary = envelope_report["trace_summary"]
    normalized_sha = summary["trace_sha256"]
    retired_instructions = summary["retired_instructions"]
    if not isinstance(normalized_sha, str) or type(retired_instructions) is not int or retired_instructions <= 0:
        raise ValueError("retained trace summary has an invalid digest or instruction count")
    ensure(normalized_sha == report["runtime_observed"]["trace_sha256"],
           "retained normalized trace receipts disagree")
    expected = CopyRingInputs(report["elf_sha256"], report["raw_log_sha256"], layout,
                              config.capacity, config.span)
    return raw, expected, normalized_sha, retired_instructions - 1


def _retained_notification() -> None:
    raw, expected, normalized_sha, terminal_order = _retained_inputs()
    result = observe_copy_ring(raw.decode("utf-8").splitlines(), expected.layout,
                               capacity=expected.capacity, span=expected.span)
    ensure(result.normalized_trace_sha256 == normalized_sha, "retained normalized trace drift")
    submission = SubmittedRequest(6462, 1, 7, 0, 1)
    take = TakeObservation(6645, 7141, 1, 0, CompletedTake(7, 1, submission))
    ensure(result.submissions == (submission,), "retained trace has a different published request")
    ensure(result.drains == (DrainObservation(7141, 1, (take,), (6499, 6541)),),
           "take entry, snapshot, epilogue, drain, or paired sends disagree with the harness")
    ensure((result.trailing_takes, result.trailing_queue_high_water, result.trailing_notification_orders)
           == ((), 0, ()), "unexpected activity after the retained drain")
    ensure(result.terminal_order == terminal_order,
           "expected terminal HTIF write was not observed")


def _malformed_effects() -> None:
    head = LAYOUT.ring_base
    send = LAYOUT.send_address
    checkpoint = (LAYOUT.drain_checkpoint, "")
    terminal = (0x84, _store(LAYOUT.tohost, 1, 8))
    valid = _trace([*_reset(), checkpoint, terminal])
    controls = [
        (f"W {head:016X} 1 0", "malformed scalar commit record"),
        (f" W {head:016X} 1 0 01", "malformed scalar commit record"),
        ("T 0", "malformed scalar commit record"),
        (f"W {send:016X} -1 0 00", "malformed scalar commit record"),
        (f"W {send + 1:016X} 0 0 00", "invalid scalar memory effect width"),
        (f"W {head:016X} 1 0 0001", "invalid scalar memory effect width"),
        (_store(send - 1, 0, 2), "invalid notification send store"),
        (_store(send + 1, 0), "invalid notification send store"),
        (_store(LAYOUT.tohost - 1, 0, 2), "scalar trace does not terminate with HTIF success"),
        (_store(LAYOUT.tohost + 1, 0), "scalar trace does not terminate with HTIF success"),
    ]
    for effect, refusal in controls:
        records = [*valid[:-2], effect, *valid[-2:]]
        try:
            observe_copy_ring(records, LAYOUT, capacity=2, span=4)
        except ValueError as error:
            ensure(str(error) == refusal, f"{effect!r}: unexpected refusal {error}")
            continue
        raise AssertionError(f"malformed effect disappeared from otherwise valid trace: {effect!r}")

    duplicate_sends = [*valid[:-2], _store(send, 2, 8), _store(send, 1, 8), *valid[-2:]]
    try:
        observe_copy_ring(duplicate_sends, LAYOUT, capacity=2, span=4)
    except ValueError as error:
        ensure(str(error) == "multiple notification sends under one scalar instruction",
               f"unexpected duplicate send refusal {error}")
    else:
        raise AssertionError("two send effects appeared under the same retired instruction")


def _take_output_refusals() -> None:
    *entry, length, request, tail, returned = _take(1, 0, 7, 5)
    prefix = [*_reset(), (0x20, _store(LAYOUT.ring_base, 1))]
    suffix = [(LAYOUT.drain_checkpoint, ""), (0x84, _store(LAYOUT.tohost, 1, 8))]
    controls = [
        ([*entry, request, tail, returned], "without one complete pair"),
        ([*entry, length, request, returned], "unmatched output stores"),
        ([*entry, length, request, tail, returned, *_take_reads(1, 1)], "quiescent take boundary"),
        ([*entry, length, length, request, tail, returned], "invalid copy take output store"),
        ([*entry, (0x80, length[1]), request, tail, returned], "invalid copy take output store"),
        ([*entry, (0x50, _store(LAYOUT.length_output + 1, 0)), request, tail, returned],
         "invalid copy take output store"),
        ([*entry, length, request, tail, length, returned], "invalid copy take output store"),
        ([length, *entry, request, tail, returned], "invalid copy take output store"),
    ]
    for effects, refusal in controls:
        try:
            observe_copy_ring(_trace([*prefix, *effects, *suffix]), LAYOUT, capacity=2, span=4)
        except ValueError as error:
            ensure(refusal in str(error), f"unexpected output refusal {error}")
            continue
        raise AssertionError(f"invalid take outputs accepted: {effects!r}")

    records = _trace([*prefix, *_take(1, 0, 7, 5), *suffix])
    ambiguous = replace(LAYOUT, request_output=LAYOUT.length_output + 4)
    try:
        observe_copy_ring(records, ambiguous, capacity=2, span=4)
    except ValueError as error:
        ensure(str(error) == "overlapping copy observation addresses", f"unexpected layout refusal {error}")
    else:
        raise AssertionError("overlapping copy output extents accepted")


def _take_snapshot_refusals() -> None:
    head = LAYOUT.ring_base
    entry, head_read, tail_read, length, request, publish, returned = _take(1, 0, 7, 5)
    submit = (0x20, _store(head, 1))
    suffix = [(LAYOUT.drain_checkpoint, ""), (0x84, _store(LAYOUT.tohost, 1, 8))]
    wrong_snapshot = "index read differs from its ordered ring snapshot"
    controls = [
        ([submit, entry, head_read, returned], "returns without both index reads"),
        ([submit, entry, tail_read, head_read, returned], wrong_snapshot),
        ([submit, entry, head_read, head_read, tail_read, returned], wrong_snapshot),
        ([submit, entry, _take_reads(0, 0)[1], tail_read, returned], wrong_snapshot),
        ([submit, entry, (0x34, f"R {head:016X} 2 0 0001"), tail_read, returned], wrong_snapshot),
        ([submit, entry, (0x34, f"R {head:016X} 1 1 01"), tail_read, returned], wrong_snapshot),
        ([submit, entry, (0x34, f"R {head + 1:016X} 1 0 01"), tail_read, returned], wrong_snapshot),
        ([submit, head_read], wrong_snapshot),
        ([submit, entry, head_read, length, tail_read, request, publish, returned],
         "invalid copy take output store"),
        ([*_take_reads(0, 0), submit, length, request, publish, returned], "publishes during an active scalar take"),
        (_take(0, 0, 7, 5), "publishes without a nonempty ring snapshot"),
    ]
    for effects, refusal in controls:
        try:
            observe_copy_ring(_trace([*_reset(), *effects, *suffix]), LAYOUT, capacity=2, span=4)
        except ValueError as error:
            ensure(refusal in str(error), f"unexpected take snapshot refusal {error}")
            continue
        raise AssertionError(f"invalid take snapshot accepted: {effects!r}")


def cases() -> list[Case]:
    return [Case("publication, wrap and interval accounting", _intervals),
            Case("submit arguments attribute completed requests across checkpoints", _submission_accounting),
            Case("missing, mixed-frame and reordered submit and take effects are refused", _submission_refusals),
            Case("incomplete and invalid ring traces are refused", _refusals),
            Case("trailing peak, sends and takes remain visible after the last drain", _trailing_interval),
            Case("drain ticks require one exact committed clock read at each checkpoint", _drain_clock),
            Case("malformed effects and partial device writes are refused", _malformed_effects),
            Case("successful takes require a pair of scoped request and length stores", _take_output_refusals),
            Case("take snapshots require ordered and exact adapter index reads", _take_snapshot_refusals),
            Case("observations bind exact ELF bytes, layout and retired words", _bound_inputs),
            Case("scalar capture projection joins exact observed drains to independent charges", _capture_projection),
            Case("split executable and writable loads bind to a fixed-package trace", _split_loads),
            Case("standalone purecap notification trace", _retained_notification)]
