# SPDX-License-Identifier: Apache-2.0
"""Frozen copy caller, ring wrap and corruption controls for Stage 0 execution."""

import json
from pathlib import PurePosixPath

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
    ensure(isinstance(frozen, dict) and frozen["counts"] == expected, "frozen trial is incomplete")
    controls = report["controls"]
    ensure(isinstance(controls, dict) and controls["counts"] == {
        "Submit.accepted": 2, "Submit.refused": 1, "Take.accepted": 2, "Take.refused": 1,
    }, "wire wrap and reader controls are incomplete")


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
    ensure(events[:4] == [("W", 1020, 1), ("W", 1021, 0), ("R", copy._SRC.base, 0x5A),
                          ("W", last, 0x5A)], "expected Writing before snapshot")
    copy._effects(next(calls), ring, arena)
    before = arena.copy()
    for case in ("duplicate-across-wrap", "live-reader"):
        refusal = next(calls)
        ensure(refusal.case == case and copy._effects(refusal, ring, arena) == ([], []),
               "a refusal cannot write outputs or touch payloads")
        ensure(arena == before and ring["Consumed"] == 255 and ring["Produced"] == 1, "refusal mutated state")
    arena[copy._SRC.base] = 0xFF
    fields, events = copy._effects(next(calls), ring, arena)
    ensure(fields == ["ring.Consumed", "outLength", "outRequestId"] and ring["Consumed"] == 0,
           "wrong reclamation outputs")
    ensure(events[0] == ("R", last, 0x5A) and arena[copy._DST.base] == 0x5A,
           "take must preserve the staged snapshot")
    ensure(arena[1008:1024] == bytes(16) and arena[:4] == b"\xff" * 4, "freed the wrong slot")


def _corruption() -> None:
    trial = copy._Trial({})
    take = next(call for call in copy._calls() if call.case == "snapshot")
    _, expected = copy._effects(take, trial.ring, trial.arena)
    machine = Machine({}, trial.arena.copy())
    machine.events = [("R", 12, 3), *expected]
    copy._check_memory("snapshot", machine, trial.arena, expected)
    for events in (expected[1:], [*expected, expected[-1]], [expected[1], expected[0], *expected[2:]],
                   [*expected, ("R", copy._SRC.base, 0xF2)]):
        machine.events = events
        try:
            copy._check_memory("snapshot", machine, trial.arena, expected)
        except ValueError as exc:
            ensure("ordered writes or payload reads" in str(exc), str(exc))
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


def cases() -> list[Case]:
    return [
        Case("holdfast-native-copy-frozen-caller", _caller),
        Case("holdfast-native-copy-wrap-and-reclaim", _wrap),
        Case("holdfast-native-copy-observation-corruption", _corruption),
    ]
