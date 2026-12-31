# SPDX-License-Identifier: Apache-2.0
"""Trace the privileged roots outside the [bounded slot list](roster_slots.py#resolve).

The [bootstrap](roster_bootstrap.py#inspect) supplies c1 and PCC. The
[kernel](scalar_wiring.py#roster_sites), [storage](roster_wiring.py#storage_sites)
and [copy](roster_copy.py#inspect) readers check the intervening adapters.
These witnesses identify the additional physical holders and the points
where their clearing is explicit, conditional on reaching those points.
"""

from typing import TYPE_CHECKING, Any

from vos import dialect, encoding_sites, roster_wiring
from vos.scalar_wiring import GrantReader

if TYPE_CHECKING:
    from vos import authenticated_kernel_boot, image


def _unique(reader: GrantReader, op: str, *args: int) -> int:
    sites = [pc for pc, word in reader.words.items() if word == (op, args)]
    if len(sites) != 1:
        raise ValueError(f"expected one privileged site for {op} {args}")
    return sites[0]


def _sentry(reader: GrantReader, register: int, slot: int, target: int) -> int:
    """Check that this sealed continuation derives from the current PCC without a bounds change."""
    pc = _unique(reader, "sc", register, slot, 31)
    reader.pc = max((p for p, word in reader.words.items()
                     if p < pc and word == ("auipcc", (register, 0))), default=-1)
    reader.expect("auipcc", register, 0)
    reader.literal(5, target, "privileged continuation")
    reader.expect("csetaddr", register, register, 5)
    reader.expect("csealentry", register, register)
    reader.expect("sc", register, slot, 31)
    return pc


def _clear(reader: GrantReader, retained: set[int]) -> int:
    """Check the exact complement of the selected transfer registers in both banks."""
    pc = reader.pc
    mask = sum(1 << register for register in retained)
    reader.expect("cclear", 0, ~mask & 0xffff)
    reader.expect("cclear", 1, ~(mask >> 16) & 0xffff)
    return pc


def inspect(layout: authenticated_kernel_boot._Payload, symbols: dict[str, int],
            grants: list[dict[str, Any]], bounded: list[dict[str, Any]]) -> dict[str, Any]:
    """Keep reset-derived slots distinct from bounded recipients, including unused authority."""
    sections = {s.name: s for s in layout.sections}
    offsets = {s.name: offset for s, offset in zip(layout.sections, layout.offsets, strict=True)}
    occupied = {row["address"] for row in bounded}
    by_role = {(g["issuer"], g["role"]): g for g in grants}

    def read(code: image.FixedSection, stop: int) -> GrantReader:
        if not code.executable or not 0 < stop <= len(code.data):
            raise ValueError(f"invalid privileged adapter {code.name}")
        return GrantReader(code.addr, encoding_sites.inspect_text(code.data[:stop], code.addr, {}))

    def grant_site(code: image.FixedSection, slot: str) -> int:
        pc: object = by_role[code.name, slot].get("pc")
        if type(pc) is not int or pc % 4 or not code.addr <= pc <= code.addr + len(code.data) - 4:
            raise ValueError(f"invalid grant instruction in {code.name}")
        return pc

    def frame(code: image.FixedSection, slot: str, name: str, base: int, size: int) -> int:
        grant = by_role[code.name, slot]
        if (grant["target"], grant["base"], grant["cursor"], grant["bytes"], grant["mask"],
                grant["sealed"]) != (name, base, base, size, 0xfe, False):
            raise ValueError(f"invalid privileged frame in {code.name}")
        return grant_site(code, slot)

    def holder(code: image.FixedSection, data: image.FixedSection, address: int,
               store: int, load: int, clear: int) -> dict[str, Any]:
        displacement = address - data.addr
        if (address in occupied or address % 8 or not data.writable or displacement < 0
                or data.data[displacement:displacement + 8] != bytes(8)):
            raise ValueError(f"invalid or aliased privileged slot at {address:#x}")
        occupied.add(address)
        return {"address": address, "region": data.name, "payload_offset": offsets[data.name] + displacement,
                "store_pc": store, "load_pc": load, "clear_pc": clear, "issuer": code.name,
                "store_payload_offset": offsets[code.name] + store - code.addr,
                "load_payload_offset": offsets[code.name] + load - code.addr}

    kernel, storage, copy = (sections[name] for name in (".text.kernel", ".storage.switch", ".copy.switcher"))
    private = sections[".data.kernel"]
    base = symbols["kernel_private"]
    reader = read(kernel, symbols["lifecycle_halt"] + 4 - kernel.addr)
    reader.expect("cmove", 18, 1)
    reader.pc = frame(kernel, "c31", private.name, base, 65536)
    reader.expect("candperm", 31, 31, 5)
    root = reader.pc
    reader.expect("sc", 18, 0, 31)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 31)
    continuation = _sentry(reader, 20, 96, storage.addr)
    reader.pc = symbols["lifecycle_service_dispatch"]
    reload = reader.pc
    reader.expect("lc", 20, 96, 31)
    reader.expect("sc", 0, 96, 31)
    reader.expect("lc", 1, 0, 31)
    reader.expect("sc", 0, 0, 31)
    reader.expect("cmove", 5, 0)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 5)
    _clear(reader, {1, 20})
    kernel_jump = reader.pc
    reader.expect("cjalr", 0, 20, 0)
    first = {"data": holder(kernel, private, base, root, reload + 8, reload + 12),
             "sentry": holder(kernel, private, base + 96, continuation, reload, reload + 4),
             "dispatch": kernel_jump, "target": storage.addr}

    private = sections[".storage.private"]
    reader = read(storage, (len(storage.data.rstrip(b"\0")) + 3) & ~3)
    reader.expect("cmove", 4, 1)
    reader.pc = frame(storage, "private", private.name, private.addr, 512)
    reader.expect("candperm", 31, 31, 5)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 31)
    root = reader.pc
    reader.expect("sc", 4, 80, 31)
    continuation = _sentry(reader, 7, 88, copy.addr)
    # The first crypto call must not pass the incoming root to the readiness check.
    reader.pc = _unique(reader, "lc", 1, 48, 31)
    reader.expect("lc", 1, 48, 31)
    ready = _clear(reader, {1, 2, 10, 11, 12})
    reader.expect("cjalr", 1, 1, 0)
    reader.pc = _unique(reader, "lc", 1, 80, 31)
    reload = reader.pc
    reader.expect("lc", 1, 80, 31)
    reader.expect("lc", 6, 88, 31)
    for offset, name in ((24, ".storage.stack"), (128, ".storage.0.4"), (168, ".storage.1.4")):
        reader.expect("lc", 2, offset, 31)
        roster_wiring._scrub(reader, 2, len(sections[name].data))
    reader.expect("cmove", 5, 0)
    reader.expect("cspecialrw", 0, dialect.SCRS["mtdc"], 5)
    roster_wiring._scrub(reader, 31, 512)
    scrub = reader.pc - 16
    _clear(reader, {1, 6, 7, 10})
    reader.expect("bne", 10, 0, reader.pc + 12)
    reader.expect("cmove", 7, 0)
    storage_jump = reader.pc
    reader.expect("cjalr", 0, 6, 0)
    failure_clear = reader.pc
    reader.expect("cclear", 0, 0xfb7f)
    reader.expect("slli", 10, 10, 1)
    reader.expect("ori", 10, 10, 1)
    reader.expect("sd", 10, 0, 7)
    halt = reader.pc
    reader.expect("cjal", 0, halt)
    second = {"data": holder(storage, private, private.addr + 80, root, reload, scrub),
              "sentry": holder(storage, private, private.addr + 88, continuation, reload + 4, scrub),
              "readiness_clear": ready, "dispatch": storage_jump, "target": copy.addr,
              "failure_halt": halt, "failure_clear": failure_clear, "failure_retained_registers": {}}

    reader = read(copy, len(copy.data))
    reader.expect("cmove", 4, 1)
    reader.pc = grant_site(copy, "client")
    reader.expect("candperm", 7, 7, 5)
    # c1 and its c4 copy carry the data root. c6 carried the incoming sentry.
    for pc in reader.stores:
        if pc < reader.pc and reader.words[pc][1][0] in (1, 4, 6):
            raise ValueError(f"privileged register stored before copy client dispatch at {pc:#x}")
    clear = _clear(reader, {2, 7})
    reader.expect("cjalr", 0, 7, 0)
    return {"kernel_to_storage": first, "storage_to_copy": second, "before_copy_client_clear": clear,
            "reset_roots_eliminated": False}
