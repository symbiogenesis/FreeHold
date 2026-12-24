# SPDX-License-Identifier: Apache-2.0
"""Observe [scalar reclamation](../../docs/implementation/contracts/roster-measurement.md#scalar-retirement-observations)
after the last copy visit. The privileged fixture serializes its own quanta.
"""

from dataclasses import dataclass
from pathlib import Path

from vos import compiler_diff, copy_envelope, kernel_target

# A separate revocable physical load below both placements' private data.
GRANT = 0x8000_FE00
BLOCK = 64


@dataclass(frozen=True)
class Sweep:
    word: int
    mask: int
    clock: int


def parameters(root: Path, clock: int) -> Sweep:
    return Sweep(*kernel_target.revocation_window(root, GRANT), clock)


def code(sweep: Sweep) -> list[str]:
    """The reserved stack and two explicit saved copies are scanned in separate passes."""
    lines = [f"li x5, {sweep.word}", "csetaddr c13, c4, x5", f"li x5, {sweep.clock}",
             "csetaddr c14, c4, x5", f"li x5, {GRANT}", "csetaddr c10, c4, x5",
             "csetboundsimm c10, c10, 8", "li x5, saved_grants", "csetaddr c12, c4, x5",
             "sc c10, 0(c12)", f"sc c10, {BLOCK}(c12)", "sc c2, 8(c12)", "sc c2, 72(c12)",
             "retire_clock:", "ld x5, 0(c14)", "bitmap_before:", "ld x6, 0(c13)",
             f"li x7, {sweep.mask}", "and x5, x6, x7", "beqz x5, available", "j failed",
             "available:", "or x7, x6, x7", "bitmap_publish:", "sd x7, 0(c13)", "fence rw, rw",
             "bitmap_ack:", "ld x5, 0(c13)", "beq x5, x7, published", "j failed",
             # Preserve only stack, privileged root, old bitmap and device pointers.
             "published:", "cclear 0, 0x9fab", "cclear 1, 0xffff", "barrier_clock:", "ld x5, 0(c14)"]
    for name, base, length in (("stack", "__vos_stack", compiler_diff.STACK_BYTES),
                               ("saved", "saved_grants", BLOCK * 2)):
        lines.extend([f"li x5, {base}", "csetaddr c12, c4, x5", f"li x11, {length // BLOCK}",
                      f"{name}_start:", "ld x5, 0(c14)", f"{name}_group:", "creclaim x7, (c12)",
                      f"cincoffsetimm c12, c12, {BLOCK}", "addi x11, x11, -1",
                      f"bnez x11, {name}_group", f"{name}_stop:", "ld x5, 0(c14)"])
    lines.extend([f"li x5, {GRANT}", "csetaddr c10, c4, x5", "zero_grant:", "sd x0, 0(c10)",
                  "fence rw, rw", "bitmap_release:", "sd x6, 0(c13)", "fence rw, rw",
                  "bitmap_restored:", "ld x5, 0(c13)", "beq x5, x6, restored", "j failed",
                  "restored:", "reuse_clock:", "ld x5, 0(c14)", "li x5, saved_grants",
                  "csetaddr c12, c4, x5"])
    for i in range(2):
        lines.extend([f"stale_{i}:", f"lc c11, {i * BLOCK}(c12)", "cgettag x5, c11",
                      f"beqz x5, dead_{i}", "j failed", f"dead_{i}:", f"lc c11, {i * BLOCK + 8}(c12)",
                      "cgettag x5, c11", f"bnez x5, live_{i}", "j failed", f"live_{i}:"])
    lines.extend(["csetboundsimm c10, c10, 8", "fresh_read:", "ld x5, 0(c10)",
                  "beqz x5, fresh", "j failed", "fresh:", "li x5, 42", "fresh_write:", "sd x5, 0(c10)"])
    return lines


def coordinates(symbols: dict[str, int], sweep: Sweep) -> dict[str, int]:
    names = ("retire_clock", "bitmap_before", "bitmap_publish", "bitmap_ack", "barrier_clock",
             "stack_start", "stack_group", "stack_stop", "saved_start", "saved_group", "saved_stop",
             "zero_grant", "bitmap_release", "bitmap_restored", "reuse_clock",
             "stale_0", "stale_1", "fresh_read", "fresh_write", "__vos_stack", "saved_grants")
    return {**{name: symbols[name] for name in names}, "word": sweep.word, "mask": sweep.mask}


class Observer:
    """Match ordered CLINT, bitmap, block results and post-release accesses."""

    def __init__(self, sites: dict[str, int], clock: int) -> None:
        self.sites = sites
        self.clock = clock
        self.labels = {address: name for name, address in sites.items()
                       if name not in {"mask", "word", "saved_grants", "__vos_stack",
                                       "balance", "signal", "delivered", "begin_clock"}}
        self.rows: list[tuple[int, str, str, tuple[int, ...]]] = []
        self.inputs: list[int] = []
        self.cursor: int | None = None
        self.retiring = False
        self.saved: dict[int, int] = {}
        self.group: list[tuple[str, tuple[int, ...]]] = []

    def _group(self, name: str, fields: tuple[int, ...]) -> tuple[int, int]:
        if self.cursor is None or fields[:2] != (7, 0):
            raise ValueError("missing tagged sweep cursor or group result")
        effects = iter(self.group)
        surviving = 0
        for index in range(BLOCK // 8):
            address = self.cursor + index * 8
            read = next(effects, None)
            if read is None or read[0] != "R" or read[1][:2] != (address, 8):
                raise ValueError("missing or misordered sweep granule")
            tag, bits = read[1][2:]
            if name == "saved_group" and index < 2 and (tag != 1 or self.saved.get(address) != bits):
                raise ValueError("sweep did not read the saved tagged grants")
            # Every retired grant in this fixture has its cursor at the base.
            if tag and bits & copy_envelope.CAP_ADDR_MASK == GRANT:
                if next(effects, None) != ("W", (address, 8, 0, bits)):
                    raise ValueError("sweep must clear the revoked tag without changing its bits")
            else:
                surviving |= tag << index
        if next(effects, None) is not None or surviving != fields[2]:
            raise ValueError("sweep group changed live authority or reported different tags")
        self.group.clear()
        return self.cursor, surviving

    def record(self, order: int, pc: int, kind: str, fields: tuple[int, ...]) -> bool:
        label = self.labels.get(pc)
        if kind == "X":
            if fields[0] == 12:
                self.cursor = (fields[2] & copy_envelope.CAP_ADDR_MASK) if fields[1] else None
            if label in ("stack_group", "saved_group"):
                self.rows.append((order, label, kind, self._group(label, fields)))
            if pc in (self.sites["barrier_clock"] - 8, self.sites["barrier_clock"] - 4):
                self.rows.append((order, "clear", kind, fields))
            return False
        if kind not in ("R", "W"):
            return False
        address, width, _, _ = fields
        if label in ("stack_group", "saved_group"):
            self.group.append((kind, fields))
            return False
        if label == "retire_clock":
            self.retiring = True
        saved = self.sites["saved_grants"]
        if kind == "W" and saved <= address < saved + 2 * BLOCK and not self.retiring:
            if (fields[1:3] != (8, 1) or address in self.saved or (address - saved) % BLOCK not in (0, 8)
                    or (address % BLOCK == 0 and fields[3] & copy_envelope.CAP_ADDR_MASK != GRANT)):
                raise ValueError("invalid saved grant before retirement")
            self.saved[address] = fields[3]
        if self.retiring:
            if kind == "W" and any(
                address < base + length and base < address + width
                for base, length in ((saved, 2 * BLOCK), (self.sites["__vos_stack"], compiler_diff.STACK_BYTES))
            ):
                raise ValueError("write into a holder region during reclamation")
            if label is None and address < saved + 2 * BLOCK and saved < address + width:
                label = f"neighbor_{(address - saved) // BLOCK}"
        if label is not None:
            self.rows.append((order, label, kind, fields))
            return True
        if address == GRANT and fields == (GRANT, 1, 0, 1) and kind == "R":
            self.inputs.append(order)
        elif any(address < base + 8 and base < address + width for base in (GRANT, self.sites["word"])):
            raise ValueError("unexpected grant or bitmap access")
        return False

    def report(self, last: int, last_tick: int, terminal: int) -> dict[str, object]:
        rows = iter(self.rows)
        stamps: dict[str, int] = {}

        def consume(name: str, kind: str, *, same_order: bool = False) -> tuple[int, ...]:
            nonlocal last
            row = next(rows, None)
            if (row is None or row[1:3] != (name, kind) or row[0] >= terminal
                    or (row[0] != last if same_order else row[0] <= last)):
                raise ValueError(f"missing or misordered sweep effect at {name}: {row}")
            last = row[0]
            return row[3]

        def word(name: str, kind: str, address: int, expected: int | None = None) -> int:
            fields = consume(name, kind)
            if fields[:3] != (address, 8, 0) or (expected is not None and fields[3] != expected):
                raise ValueError(f"wrong measured word at {name}")
            return fields[3]

        def stamp(name: str) -> int:
            nonlocal last_tick
            tick = word(name, "R", self.clock)
            if tick <= last_tick:
                raise ValueError(f"non-increasing sweep clock at {name}")
            stamps[name] = last_tick = tick
            return tick

        if not self.inputs or self.inputs[-1] >= last:
            raise ValueError("missing actual copy input before retirement")
        bitmap, mask = self.sites["word"], self.sites["mask"]
        stamp("retire_clock")
        before = word("bitmap_before", "R", bitmap)
        if before & mask:
            raise ValueError("copy input was already retired")
        word("bitmap_publish", "W", bitmap, before | mask)
        word("bitmap_ack", "R", bitmap, before | mask)
        for reg in range(1, 32):
            if reg not in (2, 4, 6, 13, 14) and consume("clear", "X", same_order=reg not in (1, 16)) != (reg, 0, 0):
                raise ValueError("unexpected register clear before reclamation")
        stamp("barrier_clock")
        quanta = []
        for name, start, size in (("stack", self.sites["__vos_stack"], compiler_diff.STACK_BYTES),
                                  ("saved", self.sites["saved_grants"], BLOCK * 2)):
            begin = stamp(f"{name}_start")
            for address in range(start, start + size, BLOCK):
                cursor, tags = consume(f"{name}_group", "X")
                if cursor != address or tags > 255 or (name == "saved" and tags != 2):
                    raise ValueError(f"wrong sweep group at {address:#x}")
            end = stamp(f"{name}_stop")
            quanta.append({"base": start, "bytes": size, "start_tick": begin, "end_tick": end})
        word("zero_grant", "W", GRANT, 0)
        word("bitmap_release", "W", bitmap, before)
        word("bitmap_restored", "R", bitmap, before)
        stamp("reuse_clock")
        for index in range(2):
            address = self.sites["saved_grants"] + index * BLOCK
            word(f"stale_{index}", "R", address, self.saved[address])
            if consume(f"neighbor_{index}", "R") != (address + 8, 8, 1, self.saved[address + 8]):
                raise ValueError("live neighbor changed after release")
        word("fresh_read", "R", GRANT, 0)
        word("fresh_write", "W", GRANT, 42)
        if next(rows, None) is not None or self.group:
            raise ValueError("unexpected additional sweep effects")
        return {"span_base": GRANT, "quarantined_bytes": kernel_target.RETIRED_BYTES,
                "swept_capability_bytes": sum(q["bytes"] for q in quanta),
                "sweep_quanta": quanta, "ticks": stamps, "source_reads": len(self.inputs),
                "scheduled_kernel_sweep": False}
