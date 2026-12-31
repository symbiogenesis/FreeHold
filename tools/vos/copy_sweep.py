# SPDX-License-Identifier: Apache-2.0
"""Observe [scalar reclamation](../../docs/implementation/contracts/roster-measurement.md#scalar-retirement-observations)
after the last copy visit. The privileged fixture serializes its own quanta.
"""

from dataclasses import dataclass
from pathlib import Path

from vos import compiler_diff, copy_envelope, image, kernel_target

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


class _HolderImage:
    """Reconstruct one pre-retirement holder span from its physical load and stores."""

    def __init__(self, loads: image.FixedElfLoads, base: int, size: int) -> None:
        self.base = base
        self.end = base + size
        if base % BLOCK or size <= 0 or size % BLOCK:
            raise ValueError("expected whole aligned sweep blocks")
        segment = next((s for s in loads.segments if s.address <= base and self.end <= s.address + len(s.data)
                        and s.flags == image.PF_R | image.PF_W), None)
        if segment is None:
            raise ValueError("sweep holder lacks a writable physical load")
        self.data = bytearray(segment.data[base - segment.address:self.end - segment.address])
        self.tags = bytearray(size // 8)
        self.written: set[int] = set()
        self.stores = 0
        self.checked = 0
        self.cleared = 0

    def store(self, address: int, width: int, tag: int, bits: int) -> None:
        if address >= self.end or address + width <= self.base:
            return
        if (address < self.base or address + width > self.end or width not in (1, 2, 4, 8)
                or address % width or tag not in (0, 1) or (tag and width != 8)):
            raise ValueError("invalid pre-retirement holder store")
        offset = address - self.base
        self.data[offset:offset + width] = bits.to_bytes(width, "little")
        self.tags[offset // 8] = tag
        self.written.add(offset // 8)
        self.stores += 1

    def check(self, address: int, tag: int, bits: int, revoked: bool) -> None:
        offset = address - self.base
        if address >= self.end or offset != self.checked * 8:
            raise ValueError("missing or reordered holder granule")
        if tag != self.tags[self.checked] or bits != int.from_bytes(self.data[offset:offset + 8], "little"):
            raise ValueError(f"sweep differs from holder store history at {address:#x}")
        self.checked += 1
        self.cleared += int(revoked)

    def report(self) -> dict[str, int]:
        if self.checked != len(self.tags):
            raise ValueError("incomplete sweep of the reconstructed holder")
        return {"base": self.base, "checked_bytes": self.checked * 8, "stores": self.stores,
                "written_granules": len(self.written), "tags_before_sweep": sum(self.tags),
                "cleared_tags": self.cleared}


def _base(bits: int) -> int:
    """Recover the frozen [packed base](../../model/model/core/cap_common.sail#getCapBaseBits).

    [Memory encoding](../../model/model/core/cap_format.sail#capBitsToEncCapability)
    XORs the normalized full-space exponent with the null capability's field.
    The base lies in the region starting one eighth below its high three bits.
    """
    cursor = bits & copy_envelope.CAP_ADDR_MASK
    exponent = max(0, ((bits >> 50 & 31) ^ 31) - 1)
    mantissa = bits >> 42 & 255
    unit = cursor >> exponent
    region = ((mantissa >> 5) - 1) % 8
    correction = ((mantissa >> 5) < region) - ((unit >> 5 & 7) < region)
    base = ((unit >> 8) + correction) * 256 + mantissa
    return (base << exponent) & copy_envelope.CAP_ADDR_MASK


def _retired(bits: int) -> bool:
    """The [bitmap](../../model/model/core/revocation.sail#revocation_index) selects a granule by base."""
    return _base(bits) // 8 == GRANT // 8


class _Inventory:
    """Track every observed tag destination independently of the proposed spans."""

    def __init__(self) -> None:
        self.memory: dict[int, int] = {}
        self.registers: dict[str, int] = {}
        self.destinations: set[int] = set()
        self.tagged_stores = 0
        self.tagged_register_writes = 0
        self.removed: set[int] = set()
        self.at_retirement: dict[int, int] = {}
        self.old_registers: list[str] = []
        self.at_barrier: list[str] = []
        self.protected = False
        self.late_store = False

    def record(self, label: str | None, kind: str, fields: tuple[int, ...]) -> None:
        if kind in ("X", "S"):
            register, tag, value = fields
            if not 0 <= register < 32 or (kind == "X" and register == 0):
                raise ValueError("unexpected register in measured holder inventory")
            name = f"{kind}{register}"
            if tag:
                if self.protected and _retired(value):
                    raise ValueError("retired register tag reappeared before release")
                self.tagged_register_writes += 1
                self.registers[name] = value
            else:
                self.registers.pop(name, None)
        elif kind == "W":
            address, width, tag, value = fields
            if width not in (1, 2, 4, 8) or address % width or (tag and width != 8):
                raise ValueError("malformed store in measured holder inventory")
            if tag:
                self.late_store |= bool(self.at_retirement)
                self.tagged_stores += 1
                self.destinations.add(address)
                self.memory[address] = value
            elif self.memory.pop(address & ~7, None) is not None and self.at_retirement:
                self.removed.add(address & ~7)
        elif kind == "R":
            if label == "retire_clock":
                self.at_retirement = self.memory.copy()
                self.old_registers = sorted(r for r, v in self.registers.items() if _retired(v))
            elif label == "barrier_clock":
                if any(_retired(v) for v in self.registers.values()):
                    raise ValueError("retired register tag at the sweep barrier")
                self.protected = True
                self.at_barrier = sorted(self.registers)
            elif label == "bitmap_restored":
                self.protected = False

    def report(self, holders: dict[str, _HolderImage]) -> dict[str, object]:
        if self.late_store:
            raise ValueError("tagged store after retirement")
        if self.old_registers != ["X10"] or self.at_barrier != ["S28", "X13", "X14", "X2", "X4"]:
            raise ValueError("unexpected tagged register inventory at retirement or barrier")
        # The range checks on each holder already establish writable physical loads.
        if any(not any(h.base <= a < h.end for h in holders.values()) for a in self.destinations):
            raise ValueError("tagged destination outside the physical sweep")
        tagged = {h.base + 8 * i: int.from_bytes(h.data[8 * i:8 * i + 8], "little")
                  for h in holders.values() for i, tag in enumerate(h.tags) if tag}
        revoked = {a for a, v in tagged.items() if _retired(v)}
        if (tagged != self.at_retirement or self.removed != revoked
                or self.memory != {a: v for a, v in tagged.items() if a not in revoked}
                or sum(h.cleared for h in holders.values()) != len(revoked)):
            raise ValueError("tagged holder inventory disagrees with the physical sweep")
        return {"tagged_stores": self.tagged_stores, "tagged_destinations": len(self.destinations),
                "tags_at_retirement": len(tagged), "cleared_addresses": sorted(revoked),
                "surviving_tags": len(self.memory), "tagged_register_writes": self.tagged_register_writes,
                "retired_registers_before_clear": self.old_registers, "tagged_registers_at_barrier": self.at_barrier}


class Observer:
    """Match ordered CLINT, bitmap, block results and post-release accesses."""

    def __init__(self, sites: dict[str, int], clock: int) -> None:
        self.sites = sites
        self.clock = clock
        self.holders: dict[str, _HolderImage] = {}
        self.inventory = _Inventory()
        self.labels = {address: name for name, address in sites.items()
                       if name not in {"mask", "word", "saved_grants", "__vos_stack",
                                       "balance", "signal", "delivered", "begin_clock"}}
        self.rows: list[tuple[int, str, str, tuple[int, ...]]] = []
        self.inputs: list[int] = []
        self.cursor: int | None = None
        self.retiring = False
        self.saved: dict[int, int] = {}
        self.group: list[tuple[str, tuple[int, ...]]] = []

    def bind(self, loads: image.FixedElfLoads) -> None:
        """Use the same physical loads the ring observer validated against the trace."""
        if self.holders:
            raise ValueError("sweep already bound to an image")
        stack = _HolderImage(loads, self.sites["__vos_stack"], compiler_diff.STACK_BYTES)
        saved = _HolderImage(loads, self.sites["saved_grants"], BLOCK * 2)
        if stack.base < saved.end and saved.base < stack.end:
            raise ValueError("overlapping sweep holder spans")
        self.holders = {"stack": stack, "saved": saved}

    def _group(self, name: str, fields: tuple[int, ...]) -> tuple[int, int]:
        if self.cursor is None or fields[:2] != (7, 0):
            raise ValueError("missing tagged sweep cursor or group result")
        effects = iter(self.group)
        holder = self.holders[name.removesuffix("_group")]
        surviving = 0
        for index in range(BLOCK // 8):
            address = self.cursor + index * 8
            read = next(effects, None)
            if read is None or read[0] != "R" or read[1][:2] != (address, 8):
                raise ValueError("missing or misordered sweep granule")
            tag, bits = read[1][2:]
            if name == "saved_group" and index < 2 and (tag != 1 or self.saved.get(address) != bits):
                raise ValueError("sweep did not read the saved tagged grants")
            revoked = bool(tag and _retired(bits))
            holder.check(address, tag, bits, revoked)
            if revoked:
                if next(effects, None) != ("W", (address, 8, 0, bits)):
                    raise ValueError("sweep must clear the revoked tag without changing its bits")
            else:
                surviving |= tag << index
        if next(effects, None) is not None or surviving != fields[2]:
            raise ValueError("sweep group changed live authority or reported different tags")
        self.group.clear()
        return self.cursor, surviving

    def record(self, order: int, pc: int, kind: str, fields: tuple[int, ...]) -> bool:
        if not self.holders:
            raise ValueError("sweep requires bound holder loads")
        label = self.labels.get(pc)
        self.inventory.record(label, kind, fields)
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
        if kind == "W" and not self.retiring:
            for holder in self.holders.values():
                holder.store(address, width, fields[2], fields[3])
        saved = self.sites["saved_grants"]
        if kind == "W" and saved <= address < saved + 2 * BLOCK and not self.retiring:
            if (fields[1:3] != (8, 1) or address in self.saved or (address - saved) % BLOCK not in (0, 8)
                    or (address % BLOCK == 0 and not _retired(fields[3]))):
                raise ValueError("invalid saved grant before retirement")
            self.saved[address] = fields[3]
        if self.retiring:
            if kind == "W" and any(address < h.end and h.base < address + width for h in self.holders.values()):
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
        for name, holder in self.holders.items():
            start, size = holder.base, holder.end - holder.base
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
