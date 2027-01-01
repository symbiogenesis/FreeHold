# SPDX-License-Identifier: Apache-2.0
"""Controls for the Stage 0 selector tables and nested transfer bounds."""

from typing import Any
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import dialect
from vos import holdfast_native_resources as resources


def _selectors() -> None:
    spans = {"Leaf": [7, 7], "Wide": [82, 46]}
    callee, exchange = resources._selector_tables()
    callee["overflow_counts"] = {"Leaf": [0, 0], "Wide": [58, 22]}
    pipeline = {"callee_transfers": callee, "call_registers": exchange}

    def refused(message: str) -> None:
        try:
            resources._selectors(spans, pipeline=pipeline)
        except ValueError as error:
            ensure(message in str(error), str(error))
        else:
            raise AssertionError("accepted a substituted call selector")

    live = resources._selectors(spans, pipeline=pipeline)
    ensure(live == resources._selectors(spans), "offline selectors differ from live instructions")
    for tag, op in enumerate(("ld", "lc")):
        loads = exchange["arguments"][-1]["loads"]
        ensure(loads[23][tag] == dialect.encode(op, [31, 368, 2], 0), "last saved argument")
        ensure(loads[24][tag] == dialect.encode(op, [31, 0, 6], 0), "first overflow argument")
        ensure(loads[81][tag] == dialect.encode(op, [31, 912, 6], 0), "last overflow argument")
    ensure(exchange["destinations"][23] == [dialect.encode("addi", [31, 5, 0], 0),
                                            dialect.encode("cmove", [31, 5], 0)], "register result")
    ensure(exchange["destinations"][24] == [dialect.encode(op, [5, 0, 6], 0) for op in ("sd", "sc")],
           "overflow result")
    for table in ("slots", "moves"):
        for key, value in tuple(callee[table][-1].items()):
            with patch.dict(callee[table][-1], {key: value ^ 1}):
                refused("callee transfer")
    with patch.dict(callee, errors=callee["errors"][:-1]):
        refused("callee transfer")
    for pair in ([58, 23], [22, 58], [58.0, 22]):
        with patch.dict(callee["overflow_counts"], Wide=pair):
            refused("overflow counts")
    for pair in ([83, 46], [45, 46], [82, 46.0], [82]):
        with patch.dict(spans, Wide=pair):
            refused("register span")
    for argument in (exchange["arguments"][0], exchange["arguments"][-1]):
        with patch.dict(argument, zero=0):
            refused("argument loads")
        for index in (0, 23, 24, 81):
            pairs = argument["loads"].copy()
            pairs[index] = pairs[index][::-1]
            with patch.dict(argument, loads=pairs):
                refused("argument loads")
    for index in (0, 23, 24, 81):
        destinations = exchange["destinations"].copy()
        destinations[index] = destinations[index][::-1]
        with patch.dict(exchange, destinations=destinations):
            refused("result destinations")


def _costs() -> None:
    # Two calls share one suspended frame but both pay for transferring
    # arguments, nested calls, return values and clearing.
    calls = {
        "CopyStagedPrefix": {}, "RingOccupancy": {},
        "Wrapper": {"CopyStagedPrefix": 2}, "Outer": {"Wrapper": 1, "RingOccupancy": 1},
    }
    frames = {name: {"callees": targets} for name, targets in calls.items()}
    spans = {"CopyStagedPrefix": [82, 46], "RingOccupancy": [7, 7], "Wrapper": [24, 24], "Outer": [1, 1]}
    bounds: dict[str, Any] = {
        name: {"frames": depth, "int_slots": depth, "cap_slots": 0}
        for name, depth in zip(calls, (1, 1, 2, 3), strict=True)
    }
    for optimized in (False, True):
        spill, costs = resources._bounds(frames, bounds, spans, optimized=optimized)
        ensure(spill["Outer"] == 48, "three padded integer frames")
        ensure(costs["CopyStagedPrefix"]["peak_private_bytes"] == [944, 368], "leaf overflow")
        ensure(costs["Wrapper"] == {"peak_private_bytes": [1344, 768], "call_word_bound": [428, 284]},
               "the two transfers must share storage")
        extra = 29 if optimized else 41
        ensure(costs["Outer"] == {"peak_private_bytes": [1376, 800],
                                  "call_word_bound": [428 + extra, 284 + extra]}, "nested caller costs")

    _, linked = resources._bounds(frames, bounds, spans, optimized=True, linked=True)
    outer = linked["Outer"]
    ensure(outer["call_count_bound"] == 3 and outer["linked_calls"] == {
        "depth_bound": 2, "private_byte_bound": [1408, 832], "word_bound": [490, 346],
    }, "serial callees share a frame but still pay both transfer costs")


def _scan() -> None:
    # Each record invokes all three helpers. Inlining removes the one
    # occupancy call outside the scan as well as the index call inside it.
    calls = dict.fromkeys(("DecodeSlotState", "ReadU32", "SlotIndex", "RingOccupancy"), 1)
    frames = {fn: {"callees": {}} for fn in calls}
    frames["HasLiveRequestId"] = {"callees": calls}
    spans = {fn: [7, 7] for fn in frames}
    bounds = {fn: {"frames": 1 + int(fn == "HasLiveRequestId"), "int_slots": 1, "cap_slots": 0}
              for fn in frames}
    _, linked = resources._bounds(frames, bounds, spans, optimized=True, linked=True)
    scan = linked["HasLiveRequestId"]
    ensure(scan["call_count_bound"] == 128 and scan["linked_calls"]["depth_bound"] == 1,
           "the scan must count both transfers per iteration without accumulating stack frames")
    for optimized, invocations in ((False, 1 + 3 * 64), (True, 2 * 64)):
        _, costs = resources._bounds(frames, bounds, spans, optimized=optimized)
        ensure(costs["HasLiveRequestId"]["call_word_bound"] == [30 * invocations] * 2,
               "incorrect scan multiplier")


def cases() -> list[Case]:
    return [
        Case("holdfast-native-transfer-encodings", _selectors),
        Case("holdfast-native-nested-transfer-costs", _costs),
        Case("holdfast-native-transfer-scan-loop", _scan),
    ]
