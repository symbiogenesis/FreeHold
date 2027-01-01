# SPDX-License-Identifier: Apache-2.0
"""Replay the protected caller's packed lookup and release on the retained packet returns."""

import json
from copy import deepcopy
from unittest.mock import patch

from tests.harness import Case, ensure
from tests.test_holdfast_packet_history import Data, _fixture
from vos import composition_packet, trace
from vos import holdfast_packet_caller as caller
from vos import holdfast_packet_history as history
from vos import holdfast_packet_loans as loans
from vos.corpus import find_root
from vos.jsonutil import unique_object

type Trial = tuple[loans.Routines, history._Execution, caller.Invocation, Data]


def _returned(name: str) -> Trial:
    report, _, _, receipt, logs, _ = _fixture()
    layout = json.loads((find_root() / composition_packet.CALL_LAYOUT_REL).read_bytes(), object_pairs_hook=unique_object)
    row = report["cases"][name]
    records = history._records(report, name, row, logs[name], None)
    call = caller.invocation(records, name, row["symbols"], row["result_address"], layout)
    expected, = (c for c in receipt["target_entry_observations"]["first_slice"]["calls"] if c["case"] == name)
    decoder = history.Decoder()
    state = history._Execution()
    for record, *effects in trace.instruction_groups(records):
        _, address, word = record.split()
        ensure(state.pc == int(address, 16), "packet fixture did not follow the caller")
        if state.pc == call.resume:
            return loans.Routines.from_layout(layout), state, call, expected
        ensure(state.step(*decoder.decode(int(word, 16))) == effects, "packet fixture effects differ")
    raise AssertionError("packet fixture did not return")


def _schedule(name: str) -> None:
    trial = _returned(name)
    _, returned, call, expected = trial
    before = deepcopy(vars(returned))
    original = history._Execution.step
    indices = []
    closes = []
    attempts = []

    def observe(state: history._Execution, op: str, args: list[int]) -> list[str]:
        if op == "lbu" and args == [7, 0, 8]:
            ensure(state.registers.keys() == {8, 9, 14}, "lookup inherited unrelated authority")
            indices.append(state.registers[9][1])
        if op == "addi" and args == [31, 0, 0]:
            closes.append(state.registers.get(31))
        if op == "sb" and args == [9, 0, 14] and state.registers.keys() <= {0, 9, 14}:
            attempts.append((len(closes), 14 in state.registers))
        return original(state, op, args)

    with patch.object(history._Execution, "step", observe):
        loans.exercise(*trial)
    ensure(vars(returned) == before, "reader or owner changed the resumed caller")
    success = expected["error"] == 0
    size = len(bytes.fromhex(expected["before"]))
    length = bytes.fromhex(expected["input"])[1] if success else 0
    ensure(indices == (list(range(length + 1)) if length else []), "missing payload or one-past lookup")
    grant = (1, caller._data_capability(call.bases["arena"] + 68, length, 1)) if length else None
    ensure(closes == ([grant, grant] if success else []), "both readers must close even on empty success")
    denied = [(0, False)] * size + [(1, False)] * size if success else []
    ensure(attempts == denied + [(len(closes), True)] * (2 * size),
           "owner must wait for both readers and exercise original and seeded tags")


def _mutations() -> None:
    trial = _returned("full")
    original = history._Execution.step
    base = trial[2].bases["arena"]

    def reject(site: str, reason: str) -> None:
        def corrupt(state: history._Execution, op: str, args: list[int]) -> list[str]:
            if op == "lbu" and args == [7, 0, 8] and state.registers[9][1] == 4:
                if site == "past":
                    return []
                if site == "refused register":
                    state.registers[7] = (0, 0)
                if site == "refused tag":
                    state.tags.add(base)
            if site == "locked" and op == "sb" and 14 not in state.registers:
                return []
            effects = original(state, op, args)
            if site == "cursor" and op == "cincoffset" and args == [8, 14, 9]:
                state.registers[8] = state.registers[14]
            if site == "load" and op == "lbu" and args == [7, 0, 8]:
                state.registers[7] = (1, state.registers[7][1])
            if site == "metadata" and op == "lw":
                state.data[base + 64] ^= 1
            if site == "consumer" and op == "cmove":
                state.tags.clear()
            if site == "copy read" and op == "cmove" and args == [31, 14]:
                effects.append(f"R {base + 64:016X} 1 0 {state.data[base + 64]:02X}")
            if site == "wipe progress" and op == "addi" and args[1:] == [0, 0]:
                if args[0] == 30:
                    state.pc += 4
                elif args[0] == 31:
                    state.pc -= 4
            if site == "wipe" and op == "addi" and args == [31, 0, 0]:
                state.data[base + 64] ^= 1
            if site == "owner" and op == "ld" and args == [6, 16, 12]:
                state.tags.clear()
            if site == "store" and op == "sb":
                state.data[base + 128] ^= 1
            return effects

        with patch.object(history._Execution, "step", corrupt):
            try:
                loans.exercise(*trial)
            except ValueError as error:
                ensure(reason in str(error), f"unexpected {site} refusal: {error}")
            else:
                raise AssertionError(f"accepted a changed packet {site}")

    reject("cursor", "lookup cursor")
    reject("load", "wrong payload")
    reject("past", "forbidden transfer")
    reject("refused register", "register bank")
    reject("locked", "forbidden transfer")
    reject("wipe progress", "instruction progress")
    reject("copy read", "grant copy effects")
    for site in ("metadata", "consumer", "refused tag", "wipe", "owner", "store"):
        reject(site, "bytes or tags")


def cases() -> list[Case]:
    return [
        Case("packet lookup and last reader release", lambda: _schedule("full")),
        Case("packet empty success retains the owner lock", lambda: _schedule("empty")),
        Case("packet checksum refusal frees the owner immediately", lambda: _schedule("checksum")),
        Case("packet lookup, refusal and wipe preserve the returned storage", _mutations),
    ]
