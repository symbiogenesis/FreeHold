# SPDX-License-Identifier: Apache-2.0
"""Interrupt the local packet interpreter with tag-selected save, reload and scrub blocks."""

from typing import TYPE_CHECKING, Final

from vos import dialect
from vos import holdfast_packet_caller as caller

if TYPE_CHECKING:
    from vos.holdfast_packet_history import Decoder, _Execution, _Instruction

_BANK: Final = range(1, 31)
_SIZE: Final = 32 * 8
_ZERO: Final = (0, 0)


class Switch:
    """Assume banked PC and c31, a trusted tag mask and an inaccessible private window."""

    def __init__(self, decoder: Decoder, base: int) -> None:
        def instruction(op: str, *operands: int) -> _Instruction:
            args = list(operands)
            decoded = decoder.decode(dialect.encode(op, args, 0))
            if decoded != (op, args):
                raise ValueError("packet switch instruction encoding differs")
            return decoded

        self.base = base
        self.window = caller._data_capability(base, _SIZE, caller._STACK)
        self.save = {r: (instruction("sd", r, 8*r, 31), instruction("sc", r, 8*r, 31)) for r in _BANK}
        self.clear = [instruction("lui", r, 0) for r in (31, *_BANK)]
        self.load = {r: (instruction("ld", r, 8*r, 31), instruction("lc", r, 8*r, 31)) for r in _BANK}
        self.scrub = [instruction("sd", 0, offset, 31) for offset in range(0, _SIZE, 8)]
        self.empty = dict.fromkeys(range(base, base + _SIZE), 0)
        self.slots = set(range(base, base + _SIZE, 8))

    def interrupt(self, machine: _Execution) -> int:
        """Resume on the reloaded bank. Never supply a missing register to the interrupted program."""
        pc, saved = machine.pc, machine.registers.copy()
        original, tags = machine.data.copy(), machine.tags.copy()
        meta = self.window // caller._ADDRESS_LIMIT
        if (meta in machine.bounds or original.keys() & self.empty.keys() or tags & self.slots
                or saved.get(0) != _ZERO):
            raise ValueError("packet switch window overlaps live state or zero register differs")
        machine.bounds[meta] = (self.base, self.base + _SIZE)
        # Old tagged contents include both unused end slots. Unobserved registers
        # have a scalar zero witness for this interrupt only.
        machine.data.update(enumerate(self.window.to_bytes(8, "little") * 32, self.base))
        machine.tags.update(self.slots)
        bank = machine.registers
        for r in _BANK:
            bank.setdefault(r, _ZERO)
        machine.pc = 0
        bank[31] = (1, self.window)
        for r in _BANK:
            machine.step(*self.save[r][bank[r][0]])
        for word in self.clear:
            machine.step(*word)
        if any(bank[r] != _ZERO for r in range(32)):
            raise ValueError("packet switch left a register exposed")
        for r in _BANK:
            tag, value = saved.get(r, _ZERO)
            address = self.base + 8*r
            if ((address in machine.tags) != bool(tag)
                    or any(machine.data.get(at) != b for at, b in enumerate(value.to_bytes(8, "little"), address))):
                raise ValueError("packet switch saved bytes or tag differ")
            # A different scalar in every slot forces the reload to do real work.
            bank[r] = (0, value ^ 1)
        bank[31] = (1, self.window)
        for r in _BANK:
            machine.step(*self.load[r][saved.get(r, _ZERO)[0]])
        for word in self.scrub:
            machine.step(*word)
        if machine.tags != tags or machine.data != original | self.empty:
            raise ValueError("packet switch scrub or suspended memory differs")
        if machine.pc != 4 * (30 + 31 + 30 + 32):
            raise ValueError("packet switch instruction count differs")
        steps = machine.pc // 4
        machine.pc = pc
        bank[31] = saved.get(31, _ZERO)
        for r in range(1, 32):
            if bank[r] != saved.get(r, _ZERO):
                raise ValueError("packet switch restored register differs")
            if r not in saved:
                del bank[r]
        del machine.bounds[meta]
        for address in self.empty:
            del machine.data[address]
        return steps
