# SPDX-License-Identifier: Apache-2.0
"""Check [development image](../vos/roster_target.py#_inventory) joins without launching the simulator."""

from collections.abc import Callable
from dataclasses import replace

from tests.harness import Case, ensure
from vos import composition_roster_image, image, roster_target


def _refused(call: Callable[[], object], reason: str) -> None:
    try:
        call()
    except ValueError as error:
        ensure(reason in str(error), f"wrong refusal: {error}")
        return
    raise AssertionError(f"accepted invalid join: {reason}")


def _inventory() -> None:
    boot = 0x82000000
    tohost = 0x80100000
    members = composition_roster_image.ROSTER_MEMBERS
    entries = {boot: members[0], **{0x80000000 + 4096 * n: name for n, name in enumerate(members[1:])}}
    sections = tuple(image.FixedSection("." + name, addr, bytes.fromhex("13000000"), executable=True)
                     for addr, name in entries.items() if addr != boot)
    data = image.FixedSection(".out", tohost, bytes(8), writable=True)
    sections = (*sections, data)
    wrapper = image.FixedSection(".boot", boot, bytes.fromhex("13000000"), executable=True)
    symbols = {f"{name}._start": ("." + name, addr) for addr, name in entries.items() if addr != boot}
    symbols["tohost"] = (data.name, tohost)
    blob = image.elf_bytes([*sections, wrapper], symbols, boot)
    code = roster_target._inventory(blob, sections, entries, tohost)
    ensure(all(code.word(addr) == 19 for addr in entries), "lost a member instruction")
    swapped = dict(entries)
    first, second = sections[:2]
    swapped[first.addr], swapped[second.addr] = swapped[second.addr], swapped[first.addr]
    _refused(lambda: roster_target._inventory(blob, sections, swapped, tohost), "ranks")
    altered = (replace(first, data=bytes(4)), *sections[1:])
    _refused(lambda: roster_target._inventory(blob, altered, entries, tohost), "differs from its producer")
    redirected = image.elf_bytes([*sections, wrapper], {**symbols, "storage._start": (first.name, first.addr)}, boot)
    _refused(lambda: roster_target._inventory(redirected, sections, entries, tohost), "entry for storage")
    changed = image.elf_bytes([*sections, wrapper], {**symbols, "tohost": (data.name, tohost + 4)}, boot)
    _refused(lambda: roster_target._inventory(changed, sections, entries, tohost), "HTIF symbol")


def cases() -> list[Case]:
    return [Case("roster_target_inventory", _inventory)]
