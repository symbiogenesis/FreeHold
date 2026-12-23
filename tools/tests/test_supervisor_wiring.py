# SPDX-License-Identifier: Apache-2.0
"""Check the [supervisor data grants](../../docs/implementation/contracts/supervisor-context.md#placement-and-publication)
in the straight-line restore initializer. Assume the kernel data root and
saved entry cap. This fragment does not cover entry creation, dispatch or
the [installed roster](../../docs/assurance/proof-reuse/hardware.md#installed-authority-and-isolation-probes).
"""

from typing import NamedTuple

from tests.harness import TOOLS, Case, ensure
from vos import (
    asm,
    encoding_sites,
    kernel_restore,
    lifecycle_target,
    scalar_join,
    supervisor_context,
    supervisor_manifest,
)


class Grant(NamedTuple):
    base: int
    length: int
    cursor: int
    mask: int


def _check(source: str) -> None:
    assembler = asm.Assembler(source, data_base=lifecycle_target.DATA_BASE)
    sections, _, _ = assembler.assemble()
    text = sections[0]
    sites = encoding_sites.inspect_text(bytes(text.data), text.addr, {})
    symbols = assembler.symbols
    layout = supervisor_context.layout(TOOLS.parent)
    expected: dict[int, Grant] = {}
    objects: dict[int, str] = {}
    for slot, name, length, mask in (
        (2, "supervisor_stack", lifecycle_target.STACK, 0xfe),
        (10, "supervisor_manifest", supervisor_manifest.SLOT, 3),
        (11, "acknowledgment", layout["ACK_BYTES"], 3),
        (12, "request", layout["REQ_BYTES"], 7),
    ):
        base = symbols[name]
        ensure(all(base + length <= other.base or other.base + other.length <= base
                   for other in expected.values()), f"overlapping supervisor grant for {name}")
        objects[base] = name
        expected[slot] = Grant(base, length, base + length if slot == 2 else base, mask)
    cleared: set[int] = set()
    installed: set[int] = set()
    context = entry_loaded = entry = False
    grant: Grant | None = None
    x5: int | None = None
    for pc, instruction in sites.items():
        match instruction:
            case "lui", (5, high):
                x5 = high << 12
            case "addiw", (5, 0, low):
                x5 = low
            case "addiw", (5, 5, low) if x5 is not None:
                x5 = ((x5 + low + 2**31) % 2**32) - 2**31
            case "slli", (5, 5, shift) if x5 is not None:
                x5 <<= shift
            case "addi", (5, 5, low) if x5 is not None:
                x5 += low
            case "csetaddr", (19, 18, 5) if x5 == symbols["restore_context"]:
                context = True
            case "sc", (0, offset, 19) if context and not installed and not entry:
                cleared.add(offset)
            case "csetaddr", (20, 18, 5) if x5 is not None and not entry_loaded:
                grant = Grant(x5, 0, x5, -1)
            case "csetbounds", (20, 20, 5) if (grant and not grant.length and grant.base == grant.cursor
                                               and x5 is not None and x5 > 0):
                grant = grant._replace(length=x5)
            case "candperm", (20, 20, 5) if grant and grant.mask == -1 and x5 is not None:
                grant = grant._replace(mask=x5)
            case "cincoffset", (20, 20, 5) if grant and x5 is not None:
                grant = grant._replace(cursor=grant.cursor + x5)
            case "sc", (20, offset, 19) if context and grant and offset % kernel_restore.SLOT_BYTES == 0:
                slot = offset // kernel_restore.SLOT_BYTES
                if slot in installed or expected.get(slot) != grant:
                    name = objects.get(grant.base, "unknown")
                    raise ValueError(f"initializer +{pc - text.addr:#x}: c{slot} installed {name} "
                                     f"mask {grant.mask:#x}, base {grant.base:#x}, "
                                     f"length {grant.length}, cursor {grant.cursor:#x}, "
                                     f"expected {expected.get(slot)}")
                installed.add(slot)
            case "lc", (20, 88, 31) if not entry_loaded:
                grant = None
                entry_loaded = True
            case "sc", (20, kernel_restore.ENTRY_OFFSET, 19) if context and entry_loaded and not entry:
                entry = True
            case _:
                raise ValueError(f"unsupported supervisor initializer at {pc:#x}: {instruction}")
    ensure(cleared == set(range(0, kernel_restore.CONTEXT_BYTES, kernel_restore.SLOT_BYTES)) and entry,
           "incomplete restore image")
    if missing := expected.keys() - installed:
        raise ValueError(f"missing supervisor grant c{min(missing)}")


def supervisor_wiring() -> None:
    """Assemble each mutated initializer against the emitter's actual data layout."""
    emitted = scalar_join.source(TOOLS.parent, "", "", "", (0, 0), (0, 1), 100, 100,
                                 generated_manifest=True)
    _, setup = emitted.split("    bnez x6, saved_clear_loop\n")
    setup, _ = setup.split("    li x6, 2\n    li x5, acknowledgment\n")
    source = setup + "\n.data\n" + emitted.rsplit("\n.data\n", 1)[1]
    _check(source)
    store = "    sc c20, 88(c19)\n"
    mask = "    li x5, 3\n    candperm c20, c20, x5\n" + store
    extent = supervisor_context.layout(TOOLS.parent)["ACK_BYTES"]
    writable = "\n".join(lifecycle_target._cap(20, "acknowledgment", extent, 7))
    alias = "    sc c20, 112(c19)\n"
    for original, altered, reason in (
        (mask, mask.replace("x5, 3", "x5, 7"), "c11 installed acknowledgment mask 0x7"),
        (store, store + writable + "\n" + alias, "c14 installed acknowledgment mask 0x7"),
        (store, store + alias, "c14 installed acknowledgment mask 0x3"),
        (store, "", "missing supervisor grant c11"),
        ("    li x5, acknowledgment\n", "    li x5, request\n", "c11 installed request"),
    ):
        ensure(source.count(original) == 1, f"ambiguous mutation site: {original!r}")
        try:
            _check(source.replace(original, altered))
        except ValueError as error:
            ensure(reason in str(error), f"unrelated refusal: {error}")
        else:
            raise AssertionError(f"accepted changed supervisor initializer: {altered!r}")


def cases() -> list[Case]:
    return [Case("supervisor restore grants match each required slot and mask", supervisor_wiring)]
