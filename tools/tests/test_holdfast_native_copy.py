# SPDX-License-Identifier: Apache-2.0
"""Frozen copy caller, ring wrap and corruption controls for Stage 0 execution."""

import json
from pathlib import PurePosixPath
from unittest.mock import patch

from tests.harness import Case, ensure
from vos import holdfast_native_copy as copy
from vos.corpus import find_root
from vos.holdfast_native_execution import Machine
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record

INDEPENDENT_CASES = True


def _caller() -> None:
    baseline = find_root() / "docs/implementation/retained-evidence/holdfast-q25bb-pin-0e19e94-20261214"
    parity = json.loads(read_record(baseline / "native-parity.json"), object_pairs_hook=unique_object)
    native = parity["native_report"]
    ensure(native["native_cases"]["baseline"]["exit"] == 0, "frozen caller must have passed")
    for name, digest in copy.CALLER_SHA256.items():
        ensure(native["inputs_sha256"][PurePosixPath(name).name] == digest, "frozen caller changed")
    report = copy.expected_trial()
    expected = {
        "InitGeneration.accepted": 4, "InitGeneration.refused": 1,
        "Submit.accepted": 3 + 9 * 64 + 5, "Submit.refused": 4 + 9 + 5,
        "Take.accepted": 3 + 9 * 64 + 5, "Take.refused": 4 + 5,
    }
    frozen = report["frozen"]
    ensure(isinstance(frozen, dict) and frozen["counts"] == expected
           and frozen["metadata_reads"] == 100658 and frozen["arena_accesses"] == 153526,
           "frozen trial is incomplete")
    controls = report["controls"]
    ensure(isinstance(controls, dict) and controls["counts"] == {
        "Submit.accepted": 2, "Submit.refused": 1, "Take.accepted": 2, "Take.refused": 1,
    } and controls["metadata_reads"] == 64 and controls["arena_accesses"] == 132,
           "wire wrap and reader controls are incomplete")


def _wrap() -> None:
    trial = copy._Trial({}, cursor=255)
    arena, ring = trial.arena, trial.ring
    calls = copy._controls()
    submit = next(calls)
    arena[copy._SRC.base] = 0x5A
    fields, events = copy._effects(submit, ring, arena)
    ensure(ring["Produced"] == 0 and fields == ["ring.Produced", "signal"], "wire cursor did not wrap")
    ensure(arena[1008:1024] == bytes.fromhex("78563412 00000000 01000000 03000000"), "wrong last slot")
    last = 1024 + 63 * 4096
    ensure(events[:6] == [("R", 1020, 0), ("R", 1020, 0), ("W", 1020, 1), ("W", 1021, 0),
                          ("R", copy._SRC.base, 0x5A), ("W", last, 0x5A)], "expected Writing before snapshot")
    copy._effects(next(calls), ring, arena)
    before = arena.copy()
    for case, offsets in (
        ("duplicate-across-wrap", (1020, 1008, 1009, 1010, 1011, 12, 0, 1, 2, 3)),
        ("live-reader", (1020, 1016, 1017, 1018, 1019, 1016, 1017, 1018, 1019,
                         1008, 1009, 1010, 1011, 1021, 1020)),
    ):
        refusal = next(calls)
        before[1021] = refusal.readers
        ensure(refusal.case == case and trial.predict(refusal) == [("R", i, before[i]) for i in offsets],
               "a refusal must read just the expected metadata fields")
        ensure(arena[:copy._CALLER] == before[:copy._CALLER] and ring["Consumed"] == 255 and ring["Produced"] == 1,
               "refusal mutated state")
    arena[1021] = 0
    arena[copy._SRC.base] = 0xFF
    fields, events = copy._effects(next(calls), ring, arena)
    ensure(fields == ["ring.Consumed", "outLength", "outRequestId"] and ring["Consumed"] == 0,
           "wrong reclamation outputs")
    ensure(events[15] == ("R", last, 0x5A) and arena[copy._DST.base] == 0x5A,
           "take must preserve the staged snapshot")
    ensure(arena[1008:1024] == bytes(16) and arena[:4] == b"\xff" * 4, "freed the wrong slot")


def _refusals() -> None:
    trial = copy._Trial({})
    for call in copy._calls():
        events = trial.predict(call)
        if call.accepted:
            continue
        if call.case == "duplicate":
            ensure(events == [("R", 12, 3), ("R", 0, 41), ("R", 1, 0), ("R", 2, 0), ("R", 3, 0)],
                   "duplicate ID scan must precede any free slot read")
        elif call.case == "too-small":
            ensure(events == [("R", 12, 3), ("R", 8, 3), ("R", 9, 0), ("R", 10, 0), ("R", 11, 0)],
                   "capacity refusal must stop after the first length read")
        else:
            ensure(not events, f"{call.case} must refuse before touching the arena")


def _corruption() -> None:
    trial = copy._Trial({})
    for call in copy._calls():
        expected = trial.predict(call)
        if call.case == "snapshot":
            break
    else:
        raise AssertionError("snapshot case missing")
    machine = Machine({}, trial.arena.copy())
    machine.events = expected
    copy._check_memory("snapshot", machine, trial.arena, expected)
    for events in (expected[1:], [*expected, expected[-1]], [expected[1], expected[0], *expected[2:]],
                   [*expected[:5], *expected[9:]], [("R", 12, 0), *expected[1:]], [expected[0], *expected],
                   [*expected[:15], *expected[16:]], [*expected, ("R", copy._SRC.base, 0xF2)]):
        machine.events = events
        try:
            copy._check_memory("snapshot", machine, trial.arena, expected)
        except ValueError as exc:
            ensure("ordered arena accesses" in str(exc), str(exc))
        else:
            raise AssertionError("accepted a changed copy trace with identical final bytes")
    machine.events = expected
    for offset in (copy._DST.base, copy._DST.base + 3, copy._SRC.base, copy._CALLER, 12):
        machine.arena = trial.arena.copy()
        machine.arena[offset] ^= 1
        try:
            copy._check_memory("snapshot", machine, trial.arena, expected)
        except ValueError as exc:
            ensure("caller bytes" in str(exc), str(exc))
        else:
            raise AssertionError(f"missed byte change at {offset}")


def _live_ids() -> None:
    report = copy._scan_checks(None)
    ensure(report["overfull"] == 191 and report["absent"] == 65 + 251 and report["found"] == 64 + 5,
           "the scan must cover every counter distance, slot and state code")
    ensure(report["reads"] == 5 * (sum(range(65)) + 64 * 64) + 5 * 15 + 251 * 11,
           "overfull and Free cases must skip ID loads")
    # The match at slot 63 must not skip the next two records.
    with (patch.object(copy, "_scan_cases", return_value=[(3, 63, 3, True)]),
          patch.object(Machine, "call", return_value=True)):
        try:
            copy._scan_checks({})
        except ValueError as error:
            ensure("ordered arena accesses" in str(error), str(error))
        else:
            raise AssertionError("accepted a correct verdict without scan reads")
    with (patch.object(copy, "_scan_cases", return_value=[(65, 64, 3, True)]),
          patch.object(Machine, "call", return_value=False)):
        try:
            copy._scan_checks({})
        except ValueError as error:
            ensure("live ID mismatch" in str(error), str(error))
        else:
            raise AssertionError("overfull ring reported an available ID")


def _service_boundary() -> None:
    trial = copy._Trial({}, cursor=255)
    payload = b""
    for call in copy._round_trip():
        events = trial.predict(call)
        if not call.accepted:
            ensure(all(event[0] == "R" for event in events), "a refusal must leave memory unchanged")
        if call.name == "Submit" and call.case == "last-slot":
            payload = call.source
            ensure(len(payload) == 4096 and trial.ring["Produced"] == 0, "expected a full final slot")
        if call.name == "Take" and call.case == "last-slot":
            ensure(trial.ring == {"Generation": 1, "Produced": 0, "Consumed": 0},
                   "a busy generation changed across wrap")
            src, dst = copy._SRC.base, copy._DST.base
            ensure(trial.arena[src:src + 4096] == bytes(x ^ 255 for x in payload)
                   and trial.arena[dst:dst + 4096] == payload and trial.arena[dst + 4096] == 0xA5,
                   "retrieval must preserve the replacement and the suffix")
    ensure(trial.ring == {"Generation": 2, "Produced": 1, "Consumed": 1}, "generation reinitialization")


def cases() -> list[Case]:
    return [
        Case("holdfast-native-copy-frozen-caller", _caller),
        Case("holdfast-native-copy-wrap-and-reclaim", _wrap),
        Case("holdfast-native-copy-refusal-accesses", _refusals),
        Case("holdfast-native-copy-observation-corruption", _corruption),
        Case("holdfast-native-copy-live-id-accesses", _live_ids),
        Case("holdfast-native-copy-generation-and-maximum-round-trip", _service_boundary),
    ]
