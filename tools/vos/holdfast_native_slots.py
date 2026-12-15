# SPDX-License-Identifier: Apache-2.0
"""Compare the Q25iv slot proof receipt with the erased copy-service instructions."""

from collections.abc import Mapping
from typing import TYPE_CHECKING, Final

from vos.holdfast_native_execution import Machine, Span

if TYPE_CHECKING:
    from vos.holdfast_native_execution import Node


_PROJECTION: Final = "25b90c0f2945e34c89597f0281a469d1e98eac49c23b4033204ec3265e87b5d8"
_FUNCTIONS: Final = (
    "CanTransitionSlot", "StepSlotTransition", "SlotStateCode", "DecodeSlotState", "WriteSlotStateBytes",
)
_THEOREMS: Final = (
    "slot_guard_terminates", "slot_step_terminates", "slot_encoding", "slot_decode_roundtrip",
    "live_readers_prevent_reclamation", "metadata_execution", "metadata_writes_and_frame",
    "short_metadata_refused", "take_reclaim_guard", "slot_decode_total", "take_requires_read_permission",
)


def verify(report: object, source_sha256: str, erased_ir_sha256: str) -> dict[str, object]:
    """Bind the audited projection to the same source and erased module as the interpreter."""
    if not isinstance(report, dict) or report.get("accepted") is not True or report.get("production_admission") is not False:
        raise ValueError("slot replay must be accepted development evidence only")
    if report != {
        "scope": "stage0-schema2-copy-slot-replay", "accepted": True, "production_admission": False,
        "source_sha256": source_sha256, "erased_ir_sha256": erased_ir_sha256, "projection_sha256": _PROJECTION,
        "functions": list(_FUNCTIONS), "fragment": "Take: metadata reads through the reclamation guard",
        "theorems": list(_THEOREMS), "axioms": [],
    }:
        raise ValueError("slot projection, client or proof inventory differs")
    return {"slot_theorems": len(_THEOREMS), "slot_projection_sha256": _PROJECTION}


_OFFSETS: Final = (0, 1008)
_READERS: Final = range(256)
EXPECTED: Final = {"stores": len(_OFFSETS), "short_spans": len(_OFFSETS),
                   "reclamation": len(_READERS), "unreadable": 1}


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


def exercise(functions: Mapping[str, Node]) -> dict[str, int]:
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
    return EXPECTED.copy()
