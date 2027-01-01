# SPDX-License-Identifier: Apache-2.0
"""Check both Stage 0 allocations against the clients' erased frames and static calls."""

import json
from collections.abc import Mapping
from functools import cache
from typing import Any, Final

from vos.receipts import digest_bytes

type Row = dict[str, Any]

UNITS: Final = (
    "layout", "stack", "work", "delivery", "fault", "placement", "bank", "machine", "realization", "certificate",
)
_ALLOCATION: Final = (
    "StageLayout.footprint", "StageLayout.geometry", "StageLayout.separate", "StageLayout.suspended",
    "StageLayout.storage", "StageLayout.typed", "StageLayout.peak_bytes",
    "StageStack.init", "StageStack.spill", "StageStack.simulation", "StageStack.guarded", "StageStack.controls",
    "StageWork.exact", "StageWork.bound", "StageWork.controls",
    "StageDelivery.individual", "StageDelivery.resources", "StageDelivery.execution", "StageDelivery.invoke",
    "StageDelivery.publication", "StageDelivery.exports",
    "StageFault.legal", "StageFault.earliest", "StageFault.same_trace", "StageFault.refusal",
    "StageFault.no_publication", "StageFault.controls",
    "StagePlacement.assigned", "StagePlacement.no_padding", "StagePlacement.reserved", "StagePlacement.controls",
    "StageBank.clear_tag", "StageBank.save_cap", "StageBank.distinct", "StageBank.put", "StageBank.locations",
    "StageBank.recovered", "StageBank.update", "StageBank.controls",
    "StageMachine.inverse", "StageMachine.different",
    "StageRealization.expression_ok", "StageRealization.arguments_ok", "StageRealization.returned",
    "StageRealization.simulation", "StageCertificate.execution", "StageCertificate.publication",
    "StageCertificate.refusal", "StageCertificate.exports", "StageCertificate.coverage", "StageCertificate.controls",
)
_CLIENTS: Final = (
    *(f"{unit}_effects.{claim}_{capacity}"
      for claim in ("registers", "machine", "placement", "budgets", "allocated")
      for unit, capacity in (("packet", 3), ("packet", 9), ("slots", 0))),
)
THEOREMS: Final = (*_ALLOCATION, *_CLIENTS)
_WINDOW_LAWS: Final = (
    "StageReuse.reproduce", "StageReuse.valid", "StageReuse.exact_rebuild", "StageReuse.replay",
    "StageReuse.controls", "slots_effects.incremental_service", *_ALLOCATION,
    "StageWindow.footprint", "StageWindow.decode_store", "StageWindow.decode_load", "StageWindow.save",
    "StageWindow.restore", "StageWindow.across_call", "StageWindow.selection", "StageWindow.cleanup",
    "StageWindow.wipe_words", "StageWindow.controls",
    "StageReturn.inverse", "StageReturn.reloaded", "StageReturn.charge", "StageReturn.nested",
    "StageReturn.returns", "StageReturn.controls", "packet_effects.words_checked", "slots_effects.words_checked",
)
_WINDOW_CLIENTS: Final = ("packet_effects.windows_3", "packet_effects.windows_9", "slots_effects.windows_0", *_CLIENTS)
WINDOW_THEOREMS: Final = (*_WINDOW_LAWS, *_WINDOW_CLIENTS)
_TRANSFER_LAWS: Final = (
    *_WINDOW_LAWS,
    "StageOverflow.decode_store", "StageOverflow.decode_load", "StageOverflow.footprint",
    "StageOverflow.sweep", "StageOverflow.protected", "StageOverflow.spill", "StageOverflow.reload",
    "StageOverflow.prologue", "StageOverflow.charge", "StageOverflow.result", "StageOverflow.epilogue",
    "StageOverflow.call", "StageOverflow.controls", "packet_effects.transfer_words", "slots_effects.transfer_words",
    "packet_effects.calls_3", "packet_effects.calls_9", "slots_effects.calls_0",
    "StageArguments.checked", "StageArguments.decode", "StageArguments.reset", "StageArguments.one",
    "StageArguments.selected", "StageArguments.permutation", "StageArguments.preserve", "StageArguments.prologue",
    "StageDestination.decode_store", "StageDestination.decode_move", "StageDestination.writeback",
    "StageDestination.commit", "StageDestination.epilogue", "StageDestination.controls",
    "packet_effects.exchange_words", "slots_effects.exchange_words",
    "StageActivation.relocated", "StageActivation.descend", "StageActivation.preserved", "StageActivation.dispatch",
    "StageActivation.covered", "StageActivation.stack", "StageActivation.measured", "StageActivation.exact",
    "StageActivation.bound", "StageActivation.suspended", "StageActivation.execution", "StageActivation.coverage",
    "StageActivation.controls", "packet_effects.charged_3", "packet_effects.charged_9", "slots_effects.charged_0",
)
_LINK_LAWS: Final = (
    "StageLink.relocate", "StageLink.preserve", "StageLink.invoke", "StageLink.resume",
    "StageLinkWords.prefix", "StageLinkWords.suffix",
    "StageDispatch.linked", "StageDispatch.executed", "StageRelocations.resolved",
    "StageRelocations.coverage", "StageRelocations.distinct", "StageRelocations.fits", "StageRelocations.controls",
    "packet_effects.links_3", "packet_effects.links_9", "slots_effects.links_0",
    "StageBranches.returns", "StageBranches.bound", "StageBranches.cost", "StageBranches.controls",
    "packet_effects.nested", "packet_effects.branches_3", "packet_effects.branches_9", "slots_effects.branches_0",
    "StageCursors.steps", "StageCursors.advance", "StageCursors.decode", "StageCursors.pair",
    "StageCursors.save", "StageCursors.restore", "StageCursors.controls", "StageCursors.nested",
    "StageInvoke.linked", "StageInvoke.nested", "StageInvoke.compose",
    "StageEnvelope.exact", "StageEnvelope.cost", "StageEnvelope.fits", "StageEnvelope.bound",
    "StageEnvelope.layout", "StageEnvelope.controls", "StageEnvelope.coverage",
    "packet_effects.control_words", "slots_effects.control_words",
    "packet_effects.envelope_3", "packet_effects.envelope_9", "slots_effects.envelope_0",
    "StageRepresentation.exact", "StageRepresentation.flattened", "StageRepresentation.guarantees",
    "StageRepresentation.physical", "StageRepresentation.admission", "StageRepresentation.refusal",
    "StageRepresentation.coverage", "StageRepresentation.controls",
    "StageRepresentation.installation", "StageRepresentation.resident_controls",
    "StageLowByte.source", "StageLowByte.registers", "StageLowByte.moves", "StageLowByte.represents",
    "StageLowByte.loaded", "StageLowCall.dispatch", "StageLowCall.placed", "StageLowCall.select",
    "StageLowCall.installed", "StageLowCall.execute", "StageLowCall.controls", "slots_effects.low_byte",
    "StageWord.source", "StageWord.guarded", "StageWord.stored", "StageWordCall.shift", "StageWordCall.reload",
    "StageWordCall.increment", "StageWordCall.store", "StageWordCall.prepare_arg", "StageWordCall.linked",
    "StageWordCall.publish_byte", "StageWordImage.installed", "StageWordImage.one", "StageWordImage.next",
    "StageWordImage.leave", "StageWordImage.effects", "StageWordImage.execute", "StageWordImage.correspondence",
    "StageWordImage.controls", "slots_effects.writer",
    "packet_effects.represented_3", "packet_effects.represented_9", "slots_effects.represented_0",
)
_ROUTE_LAWS: Final = (
    "StagePath.work", "StagePath.transfers", "StagePath.exact", "StagePath.storage", "StagePath.layout",
    "StagePath.root", "StageUnwind.propagation", "StageUnwind.refund", "StageUnwind.bound",
    "StageRoute.discount", "StageRoute.allowance", "StageRoute.reduced", "StageRoute.realization",
    "StageRoute.paired", "StageRoute.coverage", "StageRoute.controls", "StageRoute.denied_after_return",
    "packet_effects.routes_3", "packet_effects.routes_9", "slots_effects.routes_0",
    "packet_effects.executed_3", "packet_effects.executed_9", "slots_effects.executed_0",
    *_WINDOW_CLIENTS,
)
ROUTE_THEOREMS: Final = (*_TRANSFER_LAWS, *_ROUTE_LAWS)
LINK_THEOREMS: Final = (*_TRANSFER_LAWS, *_LINK_LAWS, *_ROUTE_LAWS)

# These inputs need the projected terms. Reconstruct all byte peaks offline
# from the checked frame maxima, static calls and certified register spans.
_INPUTS: Final = {
    "first_slice": "9d009c07e2bd6f92c6e6b1fa8260ac8730aeed9ff41c5b582ef03509d199df51",
    "copy_service": "88fec88c9acdcd6e5f58d2769bb2646950e5788ac414f982c3ee522d42b837f0",
}
_WINDOW: Final = 24
_MAX_SPAN: Final = 82
_SCAN_CALLS: Final = frozenset(("SlotIndex", "DecodeSlotState", "ReadU32"))
_INLINED: Final = frozenset(("SlotIndex", "RingOccupancy"))


def _digest(value: object) -> str:
    return digest_bytes(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii"))


def _layout(slots: list[Row]) -> Row:
    """Place whole capability granules first, preserving declaration order within each bank."""
    positions = []
    capabilities = sum(slot["slot_kind"] == "cap" for slot in slots)
    seen = {"int": 0, "cap": 0}
    for index, slot in enumerate(slots):
        kind = slot["slot_kind"]
        if type(slot["slot"]) is not int or slot["slot"] != index or kind not in seen:
            raise ValueError(f"invalid native spill declaration at slot {index}")
        offset = 16 * seen["cap"] if kind == "cap" else 16 * capabilities + 8 * seen["int"]
        positions.append({"kind": kind, "byte_offset": offset})
        seen[kind] += 1
    return {"slots": positions, "local_spill_bytes": 16 * (capabilities + (seen["int"] + 1) // 2)}


def _transfers() -> list[Row]:
    """Assemble the save, restore and clearing instructions against FreeHold's scalar table."""
    from vos import dialect

    result = []
    for index in range(_WINDOW):
        reg, offset = 8 + index, 16 * index
        result.append({
            "register": reg, "offset": offset,
            **{op: dialect.encode(op, [reg, offset, 2], 0) for op in ("sd", "sc", "ld", "lc")},
            "clear": dialect.encode("sd", [0, offset, 2], 0),
        })
    return result


def _prefixes(spans: Row) -> Row:
    return {name: [min(span, _WINDOW) for span in pair] for name, pair in spans.items()}


def _caller_saves(observed: object, registers: Row) -> Row:
    """Keep just the transfer identity and the per-assignment prefixes after checking every word."""
    words = _transfers()
    prefixes = _prefixes({name: row["register_span"] for name, row in registers.items()})
    if _digest(observed) != _digest({"transfers": words, "prefix_lengths": prefixes}):
        raise ValueError("native caller-save instruction or register prefix mismatch")
    return {"transfers_sha256": _digest(words), "prefix_lengths": prefixes}


def _selector_tables() -> tuple[Row, Row]:
    """Encode the callee's scratch transfers and every scalar/capability argument and result pair."""
    from vos.dialect import encode

    # The child returns in x5/c5. Its overflow follows the caller saves
    # under c2. The caller's own overflow starts at offset zero under c6.
    registers = range(8, 8 + _WINDOW)
    arguments: list[Row] = [
        {"register": reg, "zero": encode("addi", [reg, 0, 0], 0), "loads": []} for reg in registers
    ]
    destinations = []
    slots = []
    moves = []
    for index in range(_MAX_SPAN):
        offset = index * 16
        slots.append({
            "offset": offset, "clear": encode("sd", [0, offset, 2], 0),
            **{op: encode(op, [5, offset, 2], 0) for op in ("sd", "sc", "ld", "lc")},
        })
        if index < _WINDOW:
            physical = registers[index]
            moves.append({"register": physical, "addi": encode("addi", [5, physical, 0], 0),
                          "cmove": encode("cmove", [5, physical], 0)})
            destinations.append([encode("addi", [physical, 5, 0], 0), encode("cmove", [physical, 5], 0)])
            base = 2
        else:
            base = 6
            offset -= 16 * _WINDOW
            destinations.append([encode(op, [5, offset, base], 0) for op in ("sd", "sc")])
        for row, reg in zip(arguments, registers, strict=True):
            row["loads"].append([encode(op, [reg, offset, base], 0) for op in ("ld", "lc")])
    errors = [encode("addi", [5, 0, code], 0) for code in range(32)]
    return {"slots": slots, "moves": moves, "errors": errors}, {"arguments": arguments, "destinations": destinations}


@cache
def _selector_digests() -> tuple[str, str]:
    # Both clients and assignments use the same immutable instruction table.
    callee, exchange = _selector_tables()
    return _digest(callee), _digest(exchange)


def _selectors(spans: Row, *, pipeline: Row | None = None) -> Row:
    callee, exchange = _selector_digests()
    for fn, pair in spans.items():
        if (not isinstance(pair, list) or len(pair) != 2 or any(type(span) is not int for span in pair)
                or not 0 <= pair[1] <= pair[0] <= _MAX_SPAN):
            raise ValueError(f"unsupported native transfer register span for {fn}")
    counts = {fn: [max(0, span - _WINDOW) for span in pair] for fn, pair in spans.items()}
    if pipeline is not None:
        observed = pipeline.get("callee_transfers")
        if (not isinstance(observed, dict) or _digest(observed.get("overflow_counts")) != _digest(counts)
                or _digest({k: v for k, v in observed.items() if k != "overflow_counts"}) != callee):
            raise ValueError("native callee transfer table or overflow counts differ")
        if _digest(pipeline.get("call_registers")) != exchange:
            raise ValueError("native argument loads or result destinations differ")
    return {"callee_transfers": {"table_sha256": callee, "overflow_counts": counts},
            "call_registers_sha256": exchange}


def observe(
    probes: Row, programs: Mapping[str, Row], *, windows: bool = False, routes: bool = False, linked: bool = False,
) -> Row:
    """Compare every physical placement with the erased input before discarding the layout."""
    resources = {}
    for name, functions in programs.items():
        pipeline = probes[name]["pipeline"]
        layouts = {fn: _layout(function["frame"]["spill_slots"]) for fn, function in functions.items()}
        digest = _digest(layouts)
        if _digest(pipeline["spill_layouts"]) != digest:
            raise ValueError(f"native {name} spill layout differs from frame declarations")
        resources[name] = {
            "layout_sha256": digest, "ir_budgets": pipeline["ir_budgets"], "registers": pipeline["registers"],
        }
        if windows:
            resources[name]["caller_saves"] = _caller_saves(pipeline.get("caller_saves"), pipeline["registers"])
        if routes:
            spans = {fn: row["register_span"] for fn, row in pipeline["registers"].items()}
            resources[name].update(_selectors(spans, pipeline=pipeline))
        if linked:
            from vos import holdfast_native_link

            resources[name]["relocations"] = holdfast_native_link.observe(name, functions, pipeline)
    return resources


def transfer_words(caller: int, child: int) -> int:
    """Charge the complete normal return, including selection into register 5 and writeback."""
    # Save, reload and clear the active caller window. Initialize each child
    # position once, then clear overflow again on return.
    return 3 * min(_WINDOW, caller) + child + max(0, child - _WINDOW) + 2


def _bounds(
    frames: Row, bounds: Row, spans: Row, *, optimized: bool, linked: bool = False,
) -> tuple[dict[str, int], Row]:
    """Reuse child storage between calls but charge every transfer in the frozen call graph."""
    spill: dict[str, int] = {}
    costs: Row = {}
    # A callee has fewer simultaneous frames than its caller. The input graph
    # and each per-kind maximum have been checked independently of allocation.
    for fn in sorted(frames, key=lambda key: bounds[key]["frames"]):
        sites = frames[fn]["callees"]
        children = set(sites)
        counts = {
            key: bounds[fn][key] - max((bounds[child][key] for child in children), default=0)
            for key in ("cap_slots", "int_slots")
        }
        local = 16 * (counts["cap_slots"] + (counts["int_slots"] + 1) // 2)
        calls = children - _INLINED if optimized else children
        spill[fn] = local + max((spill[child] for child in calls), default=0)
        # Only the live-ID scan nests calls inside a loop. The occupancy
        # check runs once before the scan of up to 64 ring records.
        visits = {child: sites[child] * (64 if fn == "HasLiveRequestId" and child in _SCAN_CALLS else 1)
                  for child in calls}
        private, words = [], []
        for assignment, span in enumerate(spans[fn]):
            overflow = max(0, span - _WINDOW)
            saves = min(_WINDOW, span) if calls else 0
            nested = max((costs[child]["peak_private_bytes"][assignment] for child in calls), default=0)
            private.append(local + 16 * (overflow + saves) + nested)
            words.append(sum(
                count * (transfer_words(span, spans[child][assignment]) + costs[child]["call_word_bound"][assignment])
                for child, count in visits.items()
            ))
        costs[fn] = {"peak_private_bytes": private, "call_word_bound": words}
        if linked:
            count = sum(n * (1 + costs[child]["call_count_bound"]) for child, n in visits.items())
            depth = max((1 + costs[child]["linked_calls"]["depth_bound"] for child in calls), default=0)
            # Each active caller saves the link and frame cursor. A complete
            # transfer uses four setup words, two branches and five cleanup words.
            costs[fn]["call_count_bound"] = count
            costs[fn]["linked_calls"] = {
                "depth_bound": depth, "private_byte_bound": [size + 16 * depth for size in private],
                "word_bound": [total + 11 * count for total in words],
            }
    return spill, costs


def _maxima(costs: Row) -> Row:
    return {key: list(map(max, zip(*(row[key] for row in costs.values()), strict=True)))
            for key in ("peak_private_bytes", "call_word_bound")}


def _packet_visits(capacity: int) -> Row:
    """Count statements in the frozen packet projection, including both nested calls."""
    # A framed sequence of n leaves has n-1 joins and one enclosing frame.
    # A loop adds one test per iteration and one terminal test. Expansion
    # replaces those tests with n-1 joins, retaining the checksum guards.
    width = 4
    alternatives = width + 1
    checksum = 2 * 4 + width * (1 + 6)  # guard, load, xor, increment and two joins
    copy = alternatives + 2 * 6 + width * (1 + 5)  # load, store, increment and two joins
    # Count the four refusal arms, scrub, four reads and conversion, two
    # calls, four writes and three result operations. Expand the scrub and
    # charge the individual refusal tests and the returned view's width case.
    validator = 2 * (4 + 1 + 5 + 2 + 4 + 3) + 2 * (8 - 1) + (3 + 2 + 3 + 1) + alternatives
    total = validator + checksum + copy
    return {
        "WritePacket8": [2 * 8] * 2,
        "PrepareSliceHeader": [2 * 7 + capacity * (1 + 3)] * 2,
        "ComputePacketChecksum": [checksum, checksum - 2],
        "CopyPacketToDst": [copy, copy - 2],
        "PrepareAndValidatePacket": [total, total - 4],
    }


def _client(name: str, report: Row, frames: Row, bounds: Row, *, windows: bool, routes: bool, linked: bool) -> Row:
    spans = {fn: report["registers"][fn]["register_span"] for fn in frames}
    inputs = {"layout_sha256": report["layout_sha256"], "spans": spans}
    if name == "first_slice":
        visits = {str(limit): _packet_visits(limit) for limit in (3, 9)}
    else:
        table = report["ir_budgets"]["0"]
        certified = {fn: table[fn]["statement_visit_bound"] for fn in frames if fn != "CopyStagedPrefix"}
        inputs["visits"] = certified
        # Initial index, copy loop and trailing no-op in a frame. Each
        # iteration visits a test, load, store, increment and two joins.
        visits = {"0": {**certified, "CopyStagedPrefix": [2 * 3 + 4096 * (1 + 5)] * 2}}
    if _digest(inputs) != _INPUTS[name]:
        raise ValueError(f"native {name} layout, register span or statement bound differs from certified inputs")
    prior_spill, prior = _bounds(frames, bounds, spans, optimized=False)
    spill, costs = _bounds(frames, bounds, spans, optimized=True, linked=linked)
    registers: Row = {}
    for fn in frames:
        row = {"register_span": spans[fn], "peak_private_bytes": costs[fn]["peak_private_bytes"]}
        if routes:
            row.update(costs[fn], before_optimization=prior[fn])
        registers[fn] = row
    selectors = _selectors(spans) if routes else {}
    expected: Row = {
        **selectors,
        "layout_sha256": report["layout_sha256"],
        "registers": registers,
        "ir_budgets": {
            limit: {fn: {"peak_spill_bytes": [prior_spill[fn], spill[fn]], "statement_visit_bound": table[fn]}
                    for fn in frames}
            for limit, table in visits.items()
        },
    }
    if windows:
        expected["caller_saves"] = {"transfers_sha256": _digest(_transfers()), "prefix_lengths": _prefixes(spans)}
    summary: Row = {}
    if linked:
        from vos import holdfast_native_link

        expected["relocations"] = holdfast_native_link.verify(name, report.get("relocations"), frames)
        calls = [cost["linked_calls"] for cost in costs.values()]
        summary = {
            "relocations": expected["relocations"],
            "call_count_bound": max(cost["call_count_bound"] for cost in costs.values()),
            "linked_calls": {
                "depth_bound": max(call["depth_bound"] for call in calls),
                **{key: list(map(max, zip(*(call[key] for call in calls), strict=True)))
                   for key in ("private_byte_bound", "word_bound")},
            },
        }
    if _digest(report) != _digest(expected):
        raise ValueError(f"native {name} spill, private reservation or statement count mismatch")
    return {
        **summary, "functions": len(frames),
        **({"caller_saves": expected["caller_saves"]} if windows else {}),
        "peak_spill_bytes": [max(prior_spill.values()), max(spill.values())],
        **({"before_optimization": _maxima(prior), **_maxima(costs), **selectors} if routes else
           {"peak_private_bytes": _maxima(costs)["peak_private_bytes"]}),
        "statement_visit_bound": {
            limit: list(map(max, zip(*table.values(), strict=True))) for limit, table in visits.items()
        },
    }


def verify(
    observed: object, frames: Row, proofs: Row, *, windows: bool = False, routes: bool = False, linked: bool = False,
) -> Row:
    """Join both register assignments and each capacity to the checked clients."""
    if not isinstance(observed, dict) or observed.keys() != _INPUTS.keys():
        raise ValueError("native resource client inventory mismatch")
    try:
        return {
            name: _client(name, observed[name], frames[name], proofs[kind]["frames"]["static_frame_bounds"],
                          windows=windows, routes=routes, linked=linked)
            for name, kind in (("first_slice", "packet"), ("copy_service", "service"))
        }
    except (KeyError, TypeError, IndexError, AttributeError) as error:
        raise ValueError(f"invalid native resource inventory: {error}") from error
