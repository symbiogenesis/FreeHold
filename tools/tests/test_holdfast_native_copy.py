# SPDX-License-Identifier: Apache-2.0
"""Frozen copy caller, ring wrap and corruption controls for Stage 0 execution."""

import json
from dataclasses import replace
from pathlib import PurePosixPath
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.retained import HOLDFAST_FIXTURES
from vos import holdfast_native_copy as copy
from vos.holdfast_native_execution import Machine, Ref, Span
from vos.jsonutil import unique_object
from vos.retained_evidence import read_record

INDEPENDENT_CASES = True


def _caller() -> None:
    baseline = HOLDFAST_FIXTURES / "q25bb-0e19e94-20261214"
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


def _interleaved() -> None:
    trial = copy._Trial({}, cursor=253)
    pending: dict[int, bytes] = {}
    reused = 0
    for call in copy._interleaved():
        before = trial.ring.copy()
        events = trial.predict(call)
        if not call.accepted:
            ensure(before == trial.ring and all(op == "R" for op, _, _ in events), "refusal wrote to the ring")
            if call.case == "duplicate":
                ensure(call.request in pending and len(pending) < 64 and len(events) == 5 * len(pending),
                       "duplicate check must scan every surviving ID with space available")
            continue
        if call.name == "Submit":
            ensure(call.request not in pending and len(pending) < 64, "invalid live request")
            if call.case == "refill" and call.generation == 1:
                ensure(bool(pending), "refill followed a complete drain")
                reused += 1
            pending[call.request] = call.source
        elif call.name == "Take":
            ensure(next(iter(pending)) == call.request and pending.pop(call.request) == call.payload, "stale FIFO data")
            ensure(not call.payload or call.source != call.payload, "source mutation is missing")
            offset = copy._DST.base
            ensure(trial.arena[offset:offset + len(call.payload)] == call.payload
                   and trial.arena[offset + len(call.payload)] == 0xA5, "changed output prefix or suffix")
        ensure((trial.ring["Produced"] - trial.ring["Consumed"]) % 256 == len(pending), "wrong live window")
    ensure(not pending and reused == 64 and trial.ring == {"Generation": 2, "Produced": 126, "Consumed": 126},
           "expected a full cycle of slot reuse across wire wrap")


def _stale_refill() -> None:
    """A reused ID can return the correct status and length with an obsolete prefix."""
    trial = copy._Trial({}, cursor=253)
    retired: dict[int, bytes] = {}
    for call in copy._interleaved():
        if call.name == "Take" and call.accepted:
            previous = retired.get(call.request, b"")
            if previous and call.payload and previous[0] != call.payload[0]:
                break
            retired[call.request] = call.payload
        trial.predict(call)
    else:
        raise AssertionError("missing payload-bearing request ID reuse")
    stale = replace(call, payload=previous[:1] + call.payload[1:])

    def return_old(machine: Machine, _name: str, ring: dict[str, int], _meta: object, _staging: object,
                   _dst: object, _capacity: int, length: Ref, request: Ref) -> bool:
        fields, machine.events = copy._effects(stale, ring, machine.arena)
        machine.field_events.extend((9 if span == copy._DST and field == "Length" else 0, span, field)
                                    for span, field in copy._descriptors(stale, machine.events))
        machine.field_events.extend((len(machine.events), None, field) for field in fields)
        length.value, request.value = len(call.payload), call.request
        return True

    with patch.object(Machine, "call", return_old):
        try:
            trial.run(call)
        except ValueError as error:
            ensure("caller bytes" in str(error), str(error))
        else:
            raise AssertionError("accepted an old payload under a reused ID")


def _authority() -> None:
    expected = copy._authority(None)
    ensure(expected["refusals"] == {"Submit": 11, "Take": 11}, "missing staging or caller denial")
    for submit in (False, True):
        cases_by_name = {case: (meta, stage, caller, fields)
                         for case, meta, stage, caller, fields in copy._denials(submit)}
        for name, (meta, stage, caller, fields) in cases_by_name.items():
            overlap = sum(not a.disjoint(b) for a, b in ((meta, stage), (stage, caller), (caller, meta)))
            ensure(overlap == int(name.startswith("overlap-")), "alias control changed another span")
            if not submit:
                ensure((stage, "CanWrite") not in fields, "Take needs only staging read rights")
            if name == "short":
                ensure(fields[-1] == (caller, "Length") and caller.length == 2, "missing caller bound")
    with patch.object(Machine, "call", return_value=False):
        try:
            copy._authority({})
        except ValueError as error:
            ensure("descriptor reads" in str(error), str(error))
        else:
            raise AssertionError("accepted a refusal without examining the staging descriptor")
    def store_on_refusal(machine: Machine, *args: object) -> bool:
        machine.field_events.extend((0, span, field) for span, field in next(copy._denials(True))[-1])
        machine.events.append(("W", 0, machine.arena[0]))
        return False

    with patch.object(Machine, "call", store_on_refusal):
        try:
            copy._authority({})
        except ValueError as error:
            ensure("ordered arena accesses" in str(error), str(error))
        else:
            raise AssertionError("accepted a refusal with an idempotent store")


def _read(machine: Machine, span: Span, *fields: str) -> None:
    for field in fields:
        machine._expr({"op": "read_field", "target": {"op": "var", "name": "s"}, "field": field}, {"s": span})


def _publication(submit: bool, lead: int) -> None:
    """Move only the cursor store, keeping the output stores and every byte access fixed."""
    trial = copy._Trial({}, cursor=255)
    first = next(copy._controls())
    call = first
    if not submit:
        trial.predict(first)
        call = copy._Call("Take", "reclaim", True, request=first.request, payload=first.source)

    def replay(machine: Machine, _name: str, ring: dict[str, int], *args: object) -> bool:
        _, events = copy._effects(call, ring.copy(), machine.arena.copy())
        frame: dict[str, object] = {"ring": ring, "signal": args[-1], "outLength": args[-2], "outRequestId": args[-1]}

        def store(place: str, value: int) -> None:
            machine._statement({"op": "place_write", "operator": "=", "place": place,
                                "value": {"op": "const_nat", "literal": value}}, frame)

        _read(machine, copy._META, "CanRead", "CanWrite", "Length")
        if submit:
            _read(machine, copy._STAGING, "CanRead", "CanWrite", "Length")
            _read(machine, copy._SRC, "CanRead", "Length")
        else:
            _read(machine, replace(copy._STAGING, writable=False), "CanRead", "Length")
            _read(machine, copy._DST, "CanRead", "CanWrite")
        cursor = "ring.Produced" if submit else "ring.Consumed"
        for index, (op, offset, byte) in enumerate(events):
            if not submit and index == 9:
                _read(machine, copy._DST, "Length")
            if index == len(events) - lead:
                store(cursor, 0)
            if op == "W":
                machine._store(offset, byte)
            else:
                machine._load(offset)
        if not lead:
            store(cursor, 0)
        if submit:
            store("signal", 0)
        else:
            store("outLength", 1)
            store("outRequestId", first.request)
        ensure(machine.events == events, "cursor move changed byte order")
        return True

    with patch.object(Machine, "call", replay):
        try:
            trial.run(call)
        except ValueError as error:
            ensure(lead != 0 and "scalar stores out of order" in str(error), str(error))
        else:
            ensure(not lead, "accepted an early cursor store")


def _cursor_order() -> None:
    for submit in (True, False):
        # Move the store ahead of the last metadata byte, or ahead of both
        # the payload store and the fourteen metadata writes.
        for lead in (0, 1, 15):
            _publication(submit, lead)


def _short_order() -> None:
    """Read the short destination's length at different points in the metadata prefix."""
    denial = next(case for case in copy._denials(False) if case[0] == "short")
    fields = denial[-1]

    def replay(machine: Machine, *args: object) -> bool:
        for span, field in fields[:-1]:
            _read(machine, span, field)
        for offset in (12, 8, 9, 10, 11, 8, 9, 10, 11):
            if len(machine.events) == progress:
                _read(machine, *fields[-1])
            machine._load(offset)
        if len(machine.events) == progress:
            _read(machine, *fields[-1])
        ensure(machine.descriptor_reads == fields, "changed the descriptor read sequence")
        return False

    with (patch.object(copy, "_denials", side_effect=lambda submit: [] if submit else [denial]),
          patch.object(Machine, "call", replay)):
        for progress in (9, 8, 5, 0):
            try:
                copy._authority({})
            except ValueError as error:
                ensure(progress != 9 and "out of order" in str(error), str(error))
            else:
                ensure(progress == 9, "accepted a premature destination length check")


def cases() -> list[Case]:
    return [
        Case("holdfast-native-copy-frozen-caller", _caller),
        Case("holdfast-native-copy-wrap-and-reclaim", _wrap),
        Case("holdfast-native-copy-refusal-accesses", _refusals),
        Case("holdfast-native-copy-observation-corruption", _corruption),
        Case("holdfast-native-copy-live-id-accesses", _live_ids),
        Case("holdfast-native-copy-generation-and-maximum-round-trip", _service_boundary),
        Case("holdfast-native-copy-interleaved-refills", _interleaved),
        Case("holdfast-native-copy-stale-refill", _stale_refill),
        Case("holdfast-native-copy-staging-and-caller-authority", _authority),
        Case("holdfast-native-copy-cursor-publication-order", _cursor_order),
        Case("holdfast-native-copy-short-destination-order", _short_order),
    ]
