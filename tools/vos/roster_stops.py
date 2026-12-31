# SPDX-License-Identifier: Apache-2.0
"""Read [scalar authority stops](../../docs/assurance/proof-reuse/hardware.md#stopped-scalar-authority-on-the-signed-development-image)
separately from the commit trace and check them against the installation.
"""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final

from vos import holdfast_packet_caller as packing
from vos import kernel_restore, lifecycle_target, supervisor_context

if TYPE_CHECKING:
    from pathlib import Path

    from vos import roster_target

type Word = tuple[int, int]
_NULL: Final = (0, 0)
_PCC: Final = packing._DEVELOPMENT_PCC
_ADDRESS: Final = (1 << 36) - 1
_SCR: Final = {28: 34, 29: 35, 31: 36}


@dataclass(frozen=True)
class State:
    order: int
    pc: int
    registers: tuple[Word, ...]
    bitmap: tuple[int, ...]
    tagged: dict[int, int]


def read(raw: str, words: int) -> State:
    """Require a complete ordered register and bitmap census and unique aligned RAM slots."""
    if not raw.endswith("\n") or not raw.isascii():
        raise ValueError("truncated or non-ASCII scalar stop")
    lines = iter(raw.splitlines())

    def fields(kind: str, count: int, line: str | None = None) -> tuple[int, ...]:
        row = (next(lines, "") if line is None else line).split(" ")
        if (len(row) != count + 1 or row[0] != kind
                or any(not s.isdecimal() or len(s) > 20 or int(s) >= 1 << 64 or str(int(s)) != s for s in row[1:])):
            raise ValueError(f"invalid or missing scalar stop row {kind}")
        return tuple(map(int, row[1:]))

    order, pc = fields("H", 2)
    registers: list[Word] = []
    for i in range(37):
        index, tag, bits = fields("C", 3)
        if index != i or tag > 1:
            raise ValueError(f"invalid register {i} at {order}")
        registers.append((tag, bits))
    bitmap = []
    for i in range(words):
        index, value = fields("B", 2)
        if index != i:
            raise ValueError(f"invalid bitmap index {i} at {order}")
        bitmap.append(value)
    tagged: dict[int, int] = {}
    for line in lines:
        if line == f"E {len(tagged)}" and next(lines, None) is None:
            return State(order, pc, tuple(registers), tuple(bitmap), tagged)
        address, bits = fields("M", 2, line)
        if address > _ADDRESS or address % 8 or address in tagged:
            raise ValueError(f"invalid tagged slot at {order}")
        tagged[address] = bits
    raise ValueError(f"incomplete tag scan at {order}")


def _reset() -> list[Word]:
    # [Reset grants](../../model/model/postlude/step_ext.sail#ext_reset).
    regs = [_NULL] * 37
    regs[1] = (1, 25 << 59)
    for index in (2, 3):
        regs[index] = (1, packing._data_capability(0, 13, 28 + index))
    # The [development profile](../../model/config/verifiedos.json) places the DTB here.
    regs[11] = (0, 0x1000)
    for index in (32, 33, 34, 36):
        regs[index] = (1, _PCC)
    return regs


@dataclass(frozen=True)
class Stop:
    label: str
    pc: int


class Schedule:
    """Derive instruction boundaries before starting the guest."""

    def __init__(self, report: dict[str, Any], lifecycle: roster_target.Lifecycle,
                 grants: list[dict[str, Any]], plane: dict[str, Any]) -> None:
        self.stops: dict[int, Stop] = {}
        self.symbols = s = lifecycle.symbols
        life = report["observations"]["lifecycle"]
        self.retire = life["retire_order"]
        self.words, rem = divmod(plane["interval_size"], 8 * 64)
        self.word, offset = divmod(lifecycle.bitmap[0] - plane["base"], 8)
        if rem or offset or not 0 <= self.word < self.words:
            raise ValueError("unexpected retirement bitmap geometry")
        self.mask = lifecycle.bitmap[1] * ((1 << lifecycle_target.GRANTS_PER_GENERATION) - 1)
        self.grants = {row["role"]: row["bits"] for row in grants
                       if row["holder"] == "supervisor restore" and row["load_register"] is not None}
        if self.grants.keys() != {"c2", "c10", "c11", "c12", "mepcc"}:
            raise ValueError("incomplete supervisor grants")
        self.entry = self.grants["mepcc"] ^ packing._FORWARD
        self.handler, = [r["bits"] for r in grants if r["role"] == "mtcc"]
        self.private, = [r["bits"] for r in grants if r["role"] == "c31"]
        self.roots = {row["address"]: row["bits"] for row in grants if row["holder"] == "kernel"
                      and row["role"].startswith(("old root ", "fresh root "))}
        loads = [row for row in grants if row["holder"] == "kernel" and row["load_register"] is not None]
        old, filtered, fresh = loads
        self.old, self.fresh = old["bits"], fresh["bits"]
        self.publication = old["order"] + 1
        self.interrupts = {t["order"] + 1: t["pc"] for t in life["traps"]}
        # [Dispatch policy](scalar_wiring.py#_Wiring.supervisor) clears the final visit's policy.
        phase = supervisor_context.ACK.index("PHASE")
        flags = [1, *(0 if ack["words"][0] == 3 else 1 if ack["words"][phase] == 0 else 2
                      for ack in life["acknowledgments"])]
        self.policy = dict(zip(life["entries"], flags, strict=True))
        observations = report["observations"]
        self.privileged = observations["privileged_slots"]

        def at(order: int, label: str, pc: int) -> None:
            if order in self.stops or pc % 4 or order >= report["expected"]["retired"]:
                raise ValueError(f"invalid stop for {label}")
            self.stops[order] = Stop(label, pc)

        at(0, "reset", report["entries"]["mmode-firmware"])
        for name, order in observations["transfers"]:
            target = (report["entries"]["kernel"] if name == "kernel"
                      else self.privileged[{"storage": "kernel_sentry", "copy": "storage_sentry"}[name]]["bits"] & _ADDRESS)
            at(order, name, target)
        at(self.publication, "publication", s["lifecycle_bitmap_publish"])
        at(filtered["order"] + 1, "filtered", s["lifecycle_old_root_tag"])
        at(fresh["order"] + 1, "fresh", s["lifecycle_fresh_root_tag"])
        # Step from the last restore slot clear through the loop tail and MEPCC reset.
        last, = [r for r in grants if r["before"] == self.retire and r["role"] == "mepcc" and r["clear"]]
        clear_pc = s["lifecycle_resident_observation"] - 4
        clear = last["order"] + (clear_pc - last["pc"]) // 4
        at(clear, "clear", clear_pc)
        at(clear + 1, "cleared", s["lifecycle_resident_observation"])
        save = s["lifecycle_timer_entry"]
        for entry, trap in zip(life["entries"], life["traps"], strict=True):
            at(entry, "dispatch", report["entries"]["supervisor"])
            at(trap["order"] + 1, "interrupt", save)
            pc = s["lifecycle_trap_scrub_end"]
            at(trap["order"] + 1 + (pc - save) // 4, "saved", pc)
        self.stops = dict(sorted(self.stops.items()))

    def check(self, state: State, interrupted: State | None) -> None:
        order, regs, ram = state.order, state.registers, state.tagged
        stop = self.stops[order]
        label = stop.label
        if state.pc != stop.pc or regs[32] != regs[33] or regs[32][0] != 1:
            raise ValueError(f"wrong stopped PC or PCC at {order}")
        if any(value != (self.mask if i == self.word and order > self.publication else 0)
               for i, value in enumerate(state.bitmap)):
            raise ValueError(f"unexpected revocation state at {order}")
        if label == "reset":
            if list(regs) != _reset() or ram:
                raise ValueError("incorrect reset registers or initial tags")
            return
        if label in ("kernel", "storage", "copy"):
            target = _PCC | stop.pc
            live = {i: bits for i, (tag, bits) in enumerate(regs[:32]) if tag}
            sentry = {"kernel": 7, "storage": 20, "copy": 6}[label]
            if (live != {1: 25 << 59, sentry: target | packing._FORWARD} or regs[32] != (1, target)
                    or regs[35] != _NULL or any(row["address"] in ram for row in self.privileged.values())):
                raise ValueError(f"unexpected privileged transfer to {label} at {order}")
            return
        if (regs[34:36] != ((1, self.handler), (1, self.private))
                or any(ram.get(a) != b for a, b in self.roots.items())):
            raise ValueError(f"wrong trap capabilities or root slots at {order}")

        def frame(name: str) -> dict[int, int]:
            base = self.symbols[name]
            return {(addr - base) // 8: bits for addr, bits in ram.items()
                    if base <= addr < base + kernel_restore.CONTEXT_BYTES}

        if label == "dispatch":
            expected = {i: self.grants[f"c{i}"] for i in (2, 10, 11, 12)}
            initial = [_NULL] * 32
            for index, bits in expected.items():
                initial[index] = (1, bits)
            initial[13] = (0, self.policy[order])
            if (regs[:32] != tuple(initial) or regs[32] != (1, self.entry) or regs[36] != (1, self.grants["mepcc"])
                    or frame("restore_context") != {**expected, 32: self.grants["mepcc"]} or frame("saved_clear")):
                raise ValueError(f"wrong supervisor grant or saved context at {order}")
            stack = self.symbols["supervisor_stack"]
            if any(stack <= addr < stack + lifecycle_target.STACK for addr in ram):
                raise ValueError(f"tagged supervisor stack at {order}")
            return
        if label in ("interrupt", "saved"):
            kernel_pc = self.handler
        else:
            # The last return before bitmap publication resumes at the two
            # root reloads and the bitmap grant load.
            kernel_pc = (self.handler & ~_ADDRESS) | (self.symbols["lifecycle_bitmap_before_publish"] - 12)
        if regs[32] != (1, kernel_pc):
            raise ValueError(f"wrong kernel PCC at {order}")
        if label == "interrupt":
            if regs[36] != (1, (self.entry & ~_ADDRESS) | self.interrupts[order]):
                raise ValueError(f"wrong interrupted supervisor PCC at {order}")
            if frame("saved_clear"):
                raise ValueError(f"occupied save frame before interrupt handling at {order}")
        elif label == "saved":
            if interrupted is None or order - interrupted.order != (stop.pc - interrupted.pc) // 4:
                raise ValueError("missing interrupted state")
            saved = {i: bits for i, (tag, bits) in enumerate(interrupted.registers[:32]) if tag}
            saved[32] = interrupted.registers[36][1]
            base = self.symbols["saved_clear"]
            additions = {base + 8 * i: bits for i, bits in saved.items()}
            if (ram != interrupted.tagged | additions or regs[36] != interrupted.registers[36]
                    or regs[:32] != (*([_NULL] * 31), (1, self.private))):
                raise ValueError(f"incorrect saved frame or uncleared register at {order}")
        else:
            if regs[17] != (_NULL if label == "cleared" else (1, self.old)):
                raise ValueError(f"wrong resident old grant at {order}")
            if label != "publication" and regs[16] != ((0, self.old) if label == "filtered" else (1, self.fresh)):
                raise ValueError(f"wrong reload result at {order}")
            if label in ("clear", "cleared") and (
                    regs[36] != _NULL or frame("saved_clear") or frame("restore_context")):
                raise ValueError(f"retired frame or MEPCC still live at {order}")


class Observer:
    """Compare the stopped model with all prior register writes and RAM tag effects."""

    def __init__(self, schedule: Schedule) -> None:
        self.schedule = schedule
        self.registers = _reset()
        self.tagged: dict[int, int] = {}
        self.expected: dict[int, tuple[tuple[Word, ...], dict[int, int]]] = {}

    def arguments(self, work: Path) -> list[str]:
        return ["--authority-prefix", str(work / "stop"),
                *(arg for order in self.schedule.stops for arg in ("--authority-order", str(order)))]

    def feed(self, kind: str, order: int | None, fields: tuple[int, ...]) -> None:
        if kind == "I":
            if order is not None and order in self.schedule.stops:
                if order in self.expected or fields[0] != self.schedule.stops[order].pc:
                    raise ValueError(f"unexpected instruction at scalar stop {order}")
                self.expected[order] = (tuple(self.registers), self.tagged.copy())
        elif kind in ("X", "S"):
            index, tag, bits = fields
            if kind == "S":
                index = _SCR[index]
            elif not 1 <= index <= 31:
                raise ValueError(f"unexpected register write to c{index}")
            self.registers[index] = (tag, bits)
        elif kind == "W":
            address, width, tag, bits = fields
            if tag:
                if width != 8 or address % 8:
                    raise ValueError("partial tagged write")
                self.tagged[address] = bits
            else:
                self.tagged.pop(address & ~7, None)

    def finish(self, work: Path) -> list[dict[str, Any]]:
        if self.expected.keys() != self.schedule.stops.keys():
            raise ValueError("incomplete instruction orders at scalar stops")
        snapshots = []
        interrupted = None
        for order, stop in self.schedule.stops.items():
            data = (work / f"stop.{order}").read_bytes().decode("ascii")
            state = read(data, self.schedule.words)
            if state.order != order:
                raise ValueError(f"wrong scalar stop order at {order}")
            self.schedule.check(state, interrupted)
            expected, tags = self.expected[order]
            for i, (actual, predicted) in enumerate(zip(state.registers, expected, strict=True)):
                # The commit stream reports the trap bank, but only the integer PC.
                if i not in (32, 33) and actual != predicted:
                    raise ValueError(f"register {i} differs from trace at {order}: {actual} != {predicted}")
            if tags != state.tagged:
                addr = min(a for a in tags.keys() | state.tagged.keys() if tags.get(a) != state.tagged.get(a))
                raise ValueError(f"tagged RAM differs from trace at {addr:#x} at order {order}")
            interrupted = state if stop.label == "interrupt" else None
            snapshots.append({"order": order, "stage": stop.label, "pc": state.pc,
                              "tagged_words": len(tags), "capture": data})
        return snapshots
