# SPDX-License-Identifier: Apache-2.0
"""Replay the [timed caller](../../docs/implementation/contracts/roster-measurement.md#register-and-caller-agreement-on-timed-visits)
from the development reset grant through the last visit's return.
"""

from collections import Counter, deque
from typing import TYPE_CHECKING

from vos import compiler_diff, composition_packet, copy_authority, dialect, tal_copy_decode
from vos import holdfast_packet_caller as packed
from vos import tal_copy_flow as flow
from vos.holdfast_packet_stack import DATA_ROOT

if TYPE_CHECKING:
    from vos import ring_trace


def _decode(pc: int, raw: int) -> tal_copy_decode.Word:
    """The caller adds root setup and grant derivation to the service decoder's subset."""
    for op in ("auipcc", "cspecialrw", "csetaddr", "csetbounds", "candperm"):
        row = dialect.TABLE[op]
        if composition_packet._row_matches_word(raw, row):
            args = tuple(composition_packet._decode_slot(raw, slot) for slot in row.slots)
            return tal_copy_decode.Word(op, args, dest=args[0])
    return tal_copy_decode.decode(pc, raw)


class Caller:
    """Only a matching register effect can advance the caller's register state."""

    def __init__(self, entry: int, sites: dict[str, int], layout: ring_trace.CopyRingLayout,
                 visits: int, divisor: int) -> None:
        self.pc = entry
        self.registers: copy_authority.Registers = {0: (0, 0), 1: (1, DATA_ROOT << 59)}
        self.effects: deque[tuple[int, str, tuple[int, ...]]] = deque()
        self.counts: Counter[str] = Counter()
        self.clock = layout.drain_clock_address
        self.clock_return = layout.drain_checkpoint + 4
        self.remaining = visits
        self.divisor = divisor
        self.balance = sites["balance"]
        self.stack = sites["__vos_stack"]
        self.outputs = {sites["delivered"], sites["signal"], layout.length_output, layout.request_output}
        self.cells: dict[int, tuple[int, int]] = {}
        self.done = False

    def _read(self, register: int, tag: int) -> int:
        if register not in self.registers or self.registers[register][0] != tag:
            raise ValueError(f"unexpected timed caller operand in register {register}")
        return self.registers[register][1]

    def _transfer(self, order: int, op: str, reg: int, offset: int, base: int) -> int:
        width = copy_authority._WIDTH[op]
        pointer = self._read(base, 1)
        address = (pointer & copy_authority._MASK) + offset
        if op == "sc":
            frame = self.stack + compiler_diff.STACK_BYTES - 16
            stack = packed._data_capability(self.stack, compiler_diff.STACK_BYTES, packed._STACK)
            if address != frame or pointer != stack + frame - self.stack or reg != 1:
                raise ValueError("unexpected timed caller link spill")
            self.effects.append((order, "W", (frame, 8, 1, self._read(reg, 1))))
            return 0
        if offset or pointer != packed._data_capability(address, width, 2 if address == self.balance else 1):
            raise ValueError(f"wrong timed caller memory grant at {order}")
        if op == "sd":
            if address != self.balance:
                raise ValueError("unexpected timed caller store")
            value = self._read(reg, 0)
            self.effects.append((order, "W", (address, width, 0, value)))
            return 0
        if address == self.clock:
            value = order // self.divisor
        else:
            if address not in self.cells or self.cells[address][0] != width:
                raise ValueError(f"timed caller load without a matching store at {order}")
            value = self.cells[address][1]
        self.effects.append((order, "R", (address, width, 0, value)))
        return value

    def _capability(self, op: str, src: int, arg: int) -> int:
        bits = self._read(src, 1)
        cursor = bits & copy_authority._MASK
        if op == "cincoffsetimm":
            return bits + arg
        operand = self._read(arg, 0)
        if op == "csetaddr" and operand <= copy_authority._MASK:
            return bits - cursor + operand
        if bits >> 59 == DATA_ROOT:
            if op == "csetbounds" and bits - cursor == DATA_ROOT << 59:
                return packed._data_capability(cursor, operand, DATA_ROOT)
            if op == "candperm" and operand in (2, 6, 0xFFE):
                rights = {2: 1, 6: 2, 0xFFE: packed._STACK}[operand]
                return (bits & ((1 << 59) - 1)) | (rights << 59)
        raise ValueError(f"unexpected timed caller capability operation {op}")

    def step(self, order: int, pc: int, raw: int, service_entry: bool) -> None:
        if self.effects:
            raise ValueError(f"missing timed caller effect before {order}")
        if self.done:
            return
        if pc != self.pc:
            raise ValueError(f"timed caller path differs at {order}")
        if not self.remaining:
            self.done = True
            return
        if service_entry:
            # The separate service reader follows every internal transfer.
            self.pc = self._read(1, 1) & copy_authority._MASK
            return
        word = _decode(pc, raw)
        op, args = word.op, word.args
        self.pc += 4
        self.counts["caller_instructions"] += 1
        if pc == self.clock_return:
            if op != "cjalr" or args != (0, 1, 0):
                raise ValueError("missing timed caller clock return")
            self.remaining -= 1
        first, src = args[:2]
        tag, value = 1, 0
        if op in ("ld", "lwu", "lbu", "sd", "sc"):
            tag, value = 0, self._transfer(order, op, first, src, args[2])
        elif op == "cmove":
            value = self._read(src, 1)
        elif op == "auipcc":
            value = packed._DEVELOPMENT_PCC | (pc + (src << 12))
        elif op == "cspecialrw" and args == (0, 28, 9):
            self.effects.append((order, "S", (28, 1, self._read(9, 1))))
        elif op in ("csetaddr", "cincoffsetimm", "csetbounds", "candperm"):
            value = self._capability(op, src, args[2])
        elif op in ("cjal", "cjalr"):
            value = packed._DEVELOPMENT_PCC | packed._BACKWARD | self.pc
            if op == "cjal":
                self.pc = src
            else:
                target = self._read(src, 1)
                self.pc = target & copy_authority._MASK
                expected = packed._DEVELOPMENT_PCC | (0 if first else packed._BACKWARD)
                if args[2] or target - self.pc != expected:
                    raise ValueError("wrong timed caller transfer authority")
        elif op in ("beq", "bgeu"):
            left, right = self._read(first, 0), self._read(src, 0)
            if (left == right if op == "beq" else left >= right):
                self.pc = args[2]
        elif op in ("lui", "addi", "addiw", "slli", "sub"):
            inputs: list[flow._Word] = [0] * 32
            for reg in word.reads:
                inputs[reg] = self._read(reg, 0)
            tag, value = 0, flow._public(flow._alu(word, inputs), "timed caller arithmetic")
        else:
            raise ValueError(f"unsupported timed caller instruction {op}")
        if word.dest:
            self.effects.append((order, "X", (word.dest, tag, value)))

    def record(self, order: int, kind: str, fields: tuple[int, ...], service: bool) -> None:
        """Import only matched effects, including service results consumed by later caller loads."""
        if self.done:
            return
        if not service:
            if not self.effects or self.effects.popleft() != (order, kind, fields):
                raise ValueError(f"timed caller {kind} effect differs at {order}")
            self.counts["caller_accesses" if kind in ("R", "W") else "caller_register_writes"] += 1
        if kind == "X":
            self.registers[fields[0]] = fields[1], fields[2]
        elif kind == "W" and (fields[0] in self.outputs or fields[0] == self.balance):
            self.cells[fields[0]] = fields[1], fields[3]
