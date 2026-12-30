# SPDX-License-Identifier: Apache-2.0
"""Exercise the protected caller's reader and owner on the actual memory at return."""

from collections.abc import Mapping
from copy import copy
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from vos import asm, dialect
from vos import holdfast_packet_caller as caller

if TYPE_CHECKING:
    from vos.holdfast_packet_history import _Execution

type Instruction = tuple[str, list[int]]
type Code = list[Instruction]
type Record = Mapping[str, Any]


@dataclass(frozen=True)
class Routines:
    """Operand checks for the two trusted routines in the packet execution proof."""

    reader: Code
    owner: Code

    @classmethod
    def from_layout(cls, layout: Record) -> Routines:
        """Resolve every load from the checked call declaration. Branches use byte displacements."""
        result = layout["result_fields"]
        descriptor = layout["descriptor_fields"]
        view = layout["returned_view_descriptor_offset"]

        def load(reg: int, field: str, *, destination: bool = False) -> Instruction:
            offset = 0 if destination or field in result else view
            item = result[field] if field in result else descriptor[field]
            return {4: "lw", 8: "ld"}[item["bytes"]], [reg, offset + item["offset"], 12 if destination else 11]

        # The status latch precedes the early return even for a zero-length success.
        # A mismatch in a success field must reach the self-loop immediately before the exit.
        reader: Code = [
            load(5, "ok_flag"), ("addi", [15, 5, 0]), ("beq", [5, 0]),
            ("addi", [6, 0, 1]), ("bne", [5, 6]),
            load(5, "error_code"), ("bne", [5, 0]),
            load(5, "cursor"), load(6, "logical_base"), ("bne", [5, 6]),
            load(7, "copied_bytes"), load(6, "length"), ("bne", [6, 7]),
            load(8, "tag"), ("addi", [9, 0, 1]), ("bne", [8, 9]),
            load(8, "read_permission"), ("bne", [8, 9]),
            load(8, "write_permission"), ("bne", [8, 0]),
            ("beq", [7, 0]), ("cincoffset", [14, 10, 5]), ("csetbounds", [14, 14, 7]),
            ("addi", [6, 0, 2]), ("candperm", [14, 14, 6]), ("cjal", [0, 8]), ("cjal", [0, 0]),
        ]
        for index, (op, args) in enumerate(reader):
            if op in ("beq", "bne"):
                args.append(4 * (len(reader) - index - int(op == "bne")))
        owner: Code = [
            ("bne", [15, 0, 24]),
            load(5, "cursor", destination=True), load(6, "length", destination=True),
            ("cincoffset", [14, 10, 5]), ("csetbounds", [14, 14, 6]), ("cincoffset", [14, 14, 9]),
        ]
        return cls(reader, owner)

    def words(self, role: str) -> list[int]:
        """Use the local encoding table to bind the decoded operands to the generated proof."""
        encoded = []
        for index, (op, args) in enumerate({"reader": self.reader, "owner": self.owner}[role]):
            pc = asm.TEXT_BASE + 4 * index
            operands = [*args[:-1], pc + args[-1]] if op in ("bne", "beq", "cjal") else args
            encoded.append(dialect.encode(op, operands, pc))
        return encoded


def _inspect(state: _Execution, code: Code, bound: int, root: int, offsets: list[tuple[int, int]]) -> None:
    """Require the exact ordered metadata reads, including any that would not change the grant."""
    accesses = []
    end = asm.TEXT_BASE + 4 * len(code)
    for _ in range(bound):
        if state.pc == end:
            break
        if state.pc % 4 or not asm.TEXT_BASE <= state.pc < end:
            raise ValueError("packet loan routine escaped its code")
        op, args = code[(state.pc - asm.TEXT_BASE) // 4]
        for event in state.step(op, args):
            kind, *fields = event.split()
            if kind == "X":
                continue
            if kind != "R" or fields[2] != "0":
                raise ValueError("packet loan routine attempted a non-scalar read or write")
            accesses.append((int(fields[0], 16) - root, int(fields[1])))
    if state.pc != end:
        raise ValueError("packet loan routine exceeded its step bound")
    if accesses != offsets:
        raise ValueError("packet loan metadata reads differ")


def _deny(state: _Execution, op: str, reg: int, offset: int) -> None:
    try:
        state.step(op, [reg, offset, 14])
    except ValueError as error:
        if "outside authority" not in str(error):
            raise
    else:
        raise ValueError("packet loan allowed a forbidden transfer")


def _consumer(state: _Execution, address: int, payload: bytes) -> None:
    """A consumer gets one grant, independently of the trusted result and stack roots."""
    state.registers = {r: value for r, value in state.registers.items() if r == 14}
    state.registers[9] = (0, 0xA5)
    if not payload:
        if 14 in state.registers:
            raise ValueError("empty or rejected packet supplied a data grant")
        return
    grant = state.registers.get(14)
    if grant != (1, caller._data_capability(address, len(payload), 1)):
        raise ValueError("packet payload bounds or read-only permission differ")
    # Leave a second copy behind to exercise register erasure at close.
    state.step("cmove", [31, 14])
    _deny(state, "lbu", 7, -1)
    _deny(state, "lbu", 7, len(payload))
    for offset, byte in enumerate(payload):
        effects = state.step("lbu", [7, offset, 14])
        if effects != [f"R {address + offset:016X} 1 0 {byte:02X}", caller._write(7, byte)]:
            raise ValueError("packet reader observed the wrong payload")
        _deny(state, "sb", 9, offset)


def _close(state: _Execution) -> tuple[int, int]:
    """Erase the entire reader bank, including capability copies outside the public register."""
    state.registers[0] = (0, 0)
    for register in range(1, 32):
        if state.step("addi", [register, 0, 0]) != [caller._write(register, 0)]:
            raise ValueError("packet reader close effects differ")
    if state.registers != dict.fromkeys(range(32), (0, 0)):
        raise ValueError("packet reader retained authority after close")
    return state.registers[15]


def _write(state: _Execution, destination: int, size: int, index: int) -> None:
    address = destination + index
    grant = state.registers.get(14)
    if grant is None or grant != (1, caller._data_capability(destination, size, 2) + index):
        raise ValueError("restored packet destination or write permission differs")
    # On an isolated copy, a store must clear only the touched granule's tag.
    # Seed that tag explicitly since these development calls store scalar bytes.
    state.tags.add(address & ~7)
    value = state.data[address] ^ 255
    state.registers = {14: grant, 9: (0, value)}
    _deny(state, "sb", 9, -1 - index)
    _deny(state, "sb", 9, size - index)
    expected = state.data | {address: value}
    remaining = state.tags - {address & ~7}
    effects = state.step("sb", [9, 0, 14])
    if (effects != [f"W {address:016X} 1 0 {value:02X}"]
            or state.data != expected or state.tags != remaining):
        raise ValueError("restored packet store changed other bytes or tags")


def exercise(routines: Routines, returned: _Execution, call: caller.Invocation, expected: Record) -> None:
    """Replay the two proof routines without modifying the interrupted caller's continuation."""
    def trusted(descriptor: int) -> _Execution:
        state = type(returned)()
        state.registers = {0: (0, 0), 10: call.registers[10], descriptor: call.registers[descriptor]}
        state.bounds = returned.bounds.copy()
        state.data = returned.data.copy()
        state.tags = returned.tags.copy()
        return state

    success = expected["error"] == 0
    result = trusted(11)
    reads = [(0, 4)]
    if success:
        reads.extend([(4, 4), (16, 8), (24, 8), (8, 8), (32, 8), (40, 4), (44, 4), (48, 4)])
    _inspect(result, routines.reader, 32, call.bases["result"], reads)
    if result.registers.get(15) != (0, int(success)):
        raise ValueError("packet loan status latch differs")
    destination = call.bases["arena"] + 64
    size = len(bytes.fromhex(expected["before"]))
    source = bytes.fromhex(expected["input"])
    payload = source[4:4 + source[1]] if success else b""

    def owner(latch: tuple[int, int]) -> None:
        for index in range(size):
            selected = trusted(12)
            selected.registers.update({9: (0, index), 15: latch})
            accesses = [] if latch[1] else [(0, 8), (16, 8)]
            _inspect(selected, routines.owner, 8, call.bases["destination_descriptor"], accesses)
            if latch[1]:
                if 14 in selected.registers:
                    raise ValueError("packet owner recovered authority during a live loan")
            else:
                _write(selected, destination, size, index)

    # Replay the two-reader schedule checked by the [session projection](holdfast_packet_execution.py#_session).
    # The actual latch must deny restoration even after the first close, including on empty success.
    latch = result.registers[15]
    if success:
        first = copy(result)
        _consumer(first, destination + 4, payload)
        _close(first)
        owner(latch)
        _consumer(result, destination + 4, payload)
        latch = _close(result)
    elif 14 in result.registers:
        raise ValueError("rejected packet supplied a data grant")
    owner(latch)
