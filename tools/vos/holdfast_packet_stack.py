# SPDX-License-Identifier: Apache-2.0
"""Check live return authority and the final host store on the packet interpreter's actual state."""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from vos import asm, compiler_diff
from vos import holdfast_packet_caller as caller
from vos.holdfast_packet_execution import CALLER_BYTES, FRAME_BOUND

if TYPE_CHECKING:
    from vos.holdfast_packet_history import _Execution

DATA_ROOT: Final = 0b11001
OUTER_RETURN: Final = asm.TEXT_BASE + 80
_HOST_STORE: Final = asm.TEXT_BASE + 128


def _slot(machine: _Execution, address: int, expected: int) -> None:
    if address not in machine.tags or any(
        machine.data.get(at) != value for at, value in enumerate(expected.to_bytes(8, "little"), address)
    ):
        raise ValueError(f"packet live stack slot bytes or tag differ at {address:#x}")


@dataclass
class _Frame:
    parent: int
    link: int
    outer: bool
    phase: str
    base: int = 0

    @property
    def offset(self) -> int:
        return 304 if self.outer else 8

    def inspect(self, machine: _Execution, metadata: int) -> None:
        """Check saved capabilities even between the store and a later reload."""
        if self.phase in {"work", "restore"}:
            _slot(machine, self.base + self.offset, self.link)
        if self.phase != "work" and machine.registers.get(1) != (1, self.link):
            raise ValueError("packet live return sentry differs")
        if not self.outer:
            if self.phase in {"save_link", "work", "restore"}:
                _slot(machine, self.base, metadata | self.parent)
            if self.phase in {"reserve", "save_parent"} and machine.registers.get(30) != (1, metadata | self.parent):
                raise ValueError("packet copied parent stack authority differs")


class PhysicalStack:
    """Observe each decoded retirement without executing a second copy of the program."""

    def __init__(self, call: caller.Invocation, *, truncated: bool) -> None:
        self.call = call
        self.truncated = truncated
        self.top = self.cursor = call.stack_base + compiler_diff.STACK_BYTES
        self.metadata = caller._data_capability(call.stack_base, compiler_diff.STACK_BYTES, caller._STACK) - call.stack_base
        self.frames: list[_Frame] = []
        self.released = self.published = False

    def observe(self, machine: _Execution, op: str, args: list[int], effects: list[str]) -> None:
        """Check the caller, frameless guard and compiled frames before each instruction."""
        pc = machine.pc
        if self.published:
            raise ValueError("packet continued after the host verdict")
        if ((self.frames or self.released or pc == OUTER_RETURN - 4)
                and machine.registers.get(2) != (1, self.metadata | self.cursor)):
            raise ValueError("packet live stack cursor differs")
        for frame in self.frames:
            frame.inspect(machine, self.metadata)
        if pc == _HOST_STORE:
            if (not self.released or self.frames or self.cursor != self.top or op != "sd" or args != [5, 0, 31]
                    or machine.registers.get(5) != (0, 1)
                    or machine.registers.get(31) != (1, (DATA_ROOT << 59) | asm.DATA_BASE)):
                raise ValueError("packet host verdict before release or with wrong operands")
            self.published = True
            return
        for effect in effects:
            if effect.startswith(("R ", "W ")):
                _, address, size, _, _ = effect.split()
                at = int(address, 16)
                if not self.cursor <= at < at + int(size) <= self.top:
                    raise ValueError("packet transfer outside allocated frames")
        if op in {"cjal", "cjalr"} and args[0]:
            outer = not self.frames
            if (args[0] != 1 or self.released or (outer and pc != OUTER_RETURN - 4)
                    or (not outer and self.frames[-1].phase != "work")):
                raise ValueError("packet call without a saved return chain")
            link = caller._DEVELOPMENT_PCC | caller._BACKWARD | (pc + 4)
            self.frames.append(_Frame(self.cursor, link, outer, "reserve" if outer else "enter"))
            return
        if not self.frames:
            return
        current = self.frames[-1]
        if self.call.guard <= pc < self.call.refusal + 8:
            if len(self.frames) != 2 or current.phase != "enter":
                raise ValueError("packet guard frame differs")
            if op != "cjalr":
                return
            if not self.truncated:
                raise ValueError("packet guard bypassed the validator")
            current.phase = "return"
        self._advance(current, op, args)

    def _advance(self, current: _Frame, op: str, args: list[int]) -> None:
        def require(name: str, operands: list[int]) -> None:
            if op != name or args != operands:
                raise ValueError(f"packet stack {current.phase} sequence differs")

        match current.phase:
            case "enter":
                require("cmove", [30, 2])
                current.phase = "reserve"
            case "reserve":
                if op != "cincoffsetimm" or args[:2] != [2, 2]:
                    raise ValueError("packet stack reservation differs")
                size = -args[2]
                if (size <= 0 or size % 16 or self.top - self.cursor + size > FRAME_BOUND
                        or (current.outer and size != CALLER_BYTES)):
                    raise ValueError("packet stack reservation exceeds the frame plan")
                self.cursor -= size
                current.base = self.cursor
                current.phase = "save_link" if current.outer else "save_parent"
            case "save_parent":
                require("sc", [30, 0, 2])
                current.phase = "save_link"
            case "save_link":
                require("sc", [1, current.offset, 2])
                current.phase = "work"
            case "work":
                if op == "lc" and args[0] == 1:
                    require("lc", [1, current.offset, 2])
                    current.phase = "restore"
                elif op == "cjalr":
                    raise ValueError("packet return bypassed frame teardown")
            case "restore":
                if current.outer:
                    require("cincoffsetimm", [2, 2, CALLER_BYTES])
                else:
                    require("lc", [2, 0, 2])
                self.cursor = current.parent
                current.phase = "return"
            case "return":
                require("cjalr", [0, 1, 0])
                self.frames.pop()
                self.released = current.outer
            case _:
                raise ValueError(f"unknown packet stack phase {current.phase}")

    def finish(self, machine: _Execution) -> None:
        if (not self.published or machine.pc != _HOST_STORE + 4 or asm.DATA_BASE in machine.tags
                or machine.registers.get(2) != (1, self.metadata | self.top)
                or any(machine.data.get(at) != value for at, value in enumerate((1).to_bytes(8, "little"), asm.DATA_BASE))):
            raise ValueError("packet host verdict publication differs")
