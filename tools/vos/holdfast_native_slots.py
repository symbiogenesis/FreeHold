# SPDX-License-Identifier: Apache-2.0
"""Compare the Q25iv slot proof receipt with the erased copy-service instructions."""

from collections.abc import Mapping
from typing import TYPE_CHECKING, Final

from vos.holdfast_native_execution import Machine, Span

if TYPE_CHECKING:
    from vos.holdfast_native_execution import Frame, Node


_PROJECTION: Final = "25b90c0f2945e34c89597f0281a469d1e98eac49c23b4033204ec3265e87b5d8"
_FUNCTIONS: Final = (
    "CanTransitionSlot", "StepSlotTransition", "SlotStateCode", "DecodeSlotState", "WriteSlotStateBytes",
)
_THEOREMS: Final = (
    "slot_guard_terminates", "slot_step_terminates", "slot_encoding", "slot_decode_roundtrip",
    "live_readers_prevent_reclamation", "metadata_execution", "metadata_writes_and_frame",
    "short_metadata_refused", "take_reclaim_guard", "slot_decode_total", "take_requires_read_permission",
)


_RECORD_PROJECTION: Final = "213831061757b95123ae516b7e41d4a3b924c4be7a015f9025f3d92323dbbd60"
_RECORD_FUNCTIONS: Final = (*_FUNCTIONS, "RingOccupancy", "ViewValid", "SlotIndex", "PayloadLimit",
                            "LowByte", "UsizeToU32", "WriteU32", "ReadU32")
_RECORD_THEOREMS: Final = (
    *_THEOREMS,
    "occupancy_total", "wire_occupancy", "counter_occupancy", "wraparound_distance", "view_valid_total",
    "slot_index_total", "payload_limit_total", "low_byte_total", "usize_conversion_total",
    "read_word_execution", "write_word_execution", "packed_little_endian", "stored_bytes",
    "metadata_word_roundtrip", "short_word_refused", "scan_read_agrees", "denied_word_access",
    "publish_execution", "clear_execution", "record_layout", "record_readback", "disjoint_records",
)


def verify(report: object, source_sha256: str, erased_ir_sha256: str, *, records: bool) -> dict[str, object]:
    """Bind the audited projection to the same source and erased module as the interpreter."""
    if not isinstance(report, dict) or report.get("accepted") is not True or report.get("production_admission") is not False:
        raise ValueError("slot replay must be accepted development evidence only")
    projection = _RECORD_PROJECTION if records else _PROJECTION
    theorems = _RECORD_THEOREMS if records else _THEOREMS
    fragment = ("Take reclamation guard and the Submit and Take metadata commits after payload copy"
                if records else "Take: metadata reads through the reclamation guard")
    if report != {
        "scope": "stage0-schema2-copy-slot-replay", "accepted": True, "production_admission": False,
        "source_sha256": source_sha256, "erased_ir_sha256": erased_ir_sha256, "projection_sha256": projection,
        "functions": list(_RECORD_FUNCTIONS if records else _FUNCTIONS), "fragment": fragment,
        "theorems": list(theorems), "axioms": [],
    }:
        raise ValueError("slot projection, client or proof inventory differs")
    return {"slot_theorems": len(theorems), "slot_projection_sha256": projection}


_OFFSETS: Final = (0, 1008)
_READERS: Final = range(256)
_WORD_OFFSETS: Final = (0, 1020)
_FIELDS: Final = (0x87654321, 0xABCDEF09, 0xFEDCBA98)


def expected(*, records: bool) -> dict[str, int]:
    counts = {"stores": len(_OFFSETS), "short_spans": len(_OFFSETS),
              "reclamation": len(_READERS), "unreadable": 1}
    if records:
        counts.update(publish=len(_OFFSETS), clear=len(_OFFSETS), readback=2 * len(_OFFSETS) * len(_FIELDS),
                      short_words=2 * len(_WORD_OFFSETS), denied_words=2 * len(_WORD_OFFSETS))
    return counts


def _stores(functions: Mapping[str, Node], offset: int, *, short: bool) -> None:
    # The last two bytes of the slice are untouched. Truncating just one
    # still leaves both *stores* in bounds, so only the slice can refuse.
    arena = bytearray(b"\xa5" * (offset + 18))
    expected = arena.copy()
    machine = Machine(functions, arena)
    try:
        result = machine.call("WriteSlotStateBytes", Span(1, offset + (15 if short else 16), True), offset, 3, 255)
    except ValueError as error:
        if not short or str(error) != "Stage 0 span bounds exceeded":
            raise
        if machine.events or arena != expected:
            raise ValueError("slot store touched memory before the bounds refusal") from error
        return
    start = 1 + offset + 12
    expected[start:start + 2] = bytes((3, 255))
    if short or result is not None or machine.events != [("W", start, 3), ("W", start + 1, 255)] or arena != expected:
        raise ValueError("slot store footprint or slice refusal differs")


def _guard(functions: Mapping[str, Node], fragment: Node, readers: int, *, readable: bool) -> None:
    # Start just after the creation of metaView, as in the slot theorem.
    arena = bytearray(b"\xa5" * 18)
    arena[13:15] = bytes((3, readers))
    machine = Machine(functions, arena)
    try:
        result = machine._statement(fragment, {"metaView": Span(1, 16, False, readable)})
    except ValueError as error:
        if readable or str(error) != "Stage 0 read through unreadable span" or machine.events:
            raise
        return
    if not readable or machine.events != [("R", 14, readers), ("R", 13, 3)]:
        raise ValueError("Take reader or state load differs")
    if (result is None) != (readers == 0) or (result is not None and result.value is not False):
        raise ValueError("Take reclamation guard differs")


def _commit_fragment(frame: Node, *, submit: bool) -> Node:
    """Bound the stores between payload transfer and cursor update in a checked frame."""
    body = frame["body"]["stmts"]
    begin, end, cursor = (18, 24, "ring.Produced") if submit else (16, 21, "ring.Consumed")
    before, after = body[begin - 1], body[end]
    copy = before["expr"]
    transfer = (copy["op"] == "mem_copyprefix" if submit else
                copy["op"] == "call_static" and copy["callee"] == "CopyStagedPrefix")
    if (before["op"] != "eval_stmt" or not transfer
            or after["op"] != "place_write" or after["place"] != cursor):
        raise ValueError("metadata commit boundary differs")
    # The interpreter names variables. Check that transition assignments also
    # have their own frame slots, distinct from the offset and inputs.
    statements = body[begin:end]
    transitions = [stmt for stmt in statements if stmt["op"] == "val_assign"]
    destinations = ["stSubmitted", "stAccepted"] if submit else ["stFree"]
    if [step["dst"] for step in transitions] != destinations:
        raise ValueError("metadata transition destinations differ")
    slots = frame["spill_slots"]
    for step in transitions:
        index = step["slot"]
        if (type(index) is not int or not 0 <= index < len(slots)
                or slots[index]["name"] != step["dst"] or slots[index]["slot"] != index
                or slots[index]["type"] != "SlotState" or step["expr"].get("callee") != "StepSlotTransition"):
            raise ValueError("metadata transition slot differs")
    return {"op": "seq", "stmts": statements}


def _commit(functions: Mapping[str, Node], offset: int, *, submit: bool) -> None:
    name = "Submit" if submit else "Take"
    fragment = _commit_fragment(functions[name]["frame"], submit=submit)
    # The isolated fragment admits arbitrary words. Distinct high bytes
    # expose truncation and shift errors outside the frozen caller's range.
    fields = _FIELDS if submit else (0, 0, 0)
    inputs: Frame = {"meta": Span(1, 1024, True), "metaOff": offset}
    if submit:
        inputs.update(requestId=fields[0], op=fields[1], length=fields[2], stWriting="Writing")
    else:
        inputs.update(stReclaimed="Reclaimed", readers=0)
    arena = bytearray(b"\xa5" * 1026)
    start = 1 + offset
    arena[start + 12:start + 14] = bytes((1 if submit else 3, 0))
    target = arena.copy()
    record = b"".join(word.to_bytes(4, "little") for word in fields) + bytes((3 if submit else 0, 0))
    target[start:start + 14] = record
    machine = Machine(functions, arena)
    frame = inputs.copy()
    result = machine._statement(fragment, frame)
    if (result is not None or machine.field_writes or any(frame[key] != value for key, value in inputs.items())
            or arena != target or machine.events != [("W", start + i, b) for i, b in enumerate(record)]):
        raise ValueError(f"{name} metadata stores or frame differ")
    for index, word in enumerate(fields):
        machine.events.clear()
        displacement = 4 * index
        value = machine.call("ReadU32", Span(1, 1024, False), offset + displacement)
        reads = [("R", start + i, record[i]) for i in range(displacement, displacement + 4)]
        if type(value) is not int or value != word or machine.events != reads or arena != target:
            raise ValueError(f"{name} metadata readback differs")


def _word_refusal(functions: Mapping[str, Node], offset: int, *, write: bool, short: bool) -> None:
    arena = bytearray(b"\xa5" * 1026)
    machine = Machine(functions, arena)
    if short:
        span = Span(1, offset + 3, True)
        reason = "Stage 0 span bounds exceeded"
    else:
        span = Span(1, offset + 4, not write, write)
        reason = "Stage 0 write through read-only span" if write else "Stage 0 read through unreadable span"
    try:
        if write:
            machine.call("WriteU32", span, offset, _FIELDS[0])
        else:
            machine.call("ReadU32", span, offset)
    except ValueError as error:
        if str(error) != reason:
            raise
        if machine.events or arena != b"\xa5" * len(arena):
            raise ValueError("metadata word touched memory before refusal") from error
        return
    raise ValueError("missing metadata word refusal")


def exercise(functions: Mapping[str, Node], *, records: bool) -> dict[str, int]:
    """Exercise the stores and selected Take statements in the independently read export."""
    for offset in _OFFSETS:
        _stores(functions, offset, short=False)
        _stores(functions, offset, short=True)
    statements = functions["Take"]["frame"]["body"]["stmts"][11:15]
    if [stmt["op"] for stmt in statements] != ["val_assign", "val_assign", "val_assign", "branch"]:
        raise ValueError("Take reclamation fragment moved")
    fragment = {"op": "seq", "stmts": statements}
    for readers in _READERS:
        _guard(functions, fragment, readers, readable=True)
    _guard(functions, fragment, 0, readable=False)
    if records:
        for offset in _OFFSETS:
            _commit(functions, offset, submit=True)
            _commit(functions, offset, submit=False)
        for offset in _WORD_OFFSETS:
            for write in (False, True):
                _word_refusal(functions, offset, write=write, short=True)
                _word_refusal(functions, offset, write=write, short=False)
    return expected(records=records)
