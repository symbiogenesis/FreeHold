# SPDX-License-Identifier: Apache-2.0
"""Structural checks for [vos_scalar_soc_top.sv](../../rtl/vos_scalar_soc_top.sv)."""

import json

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import asm, io_compare, rtl_soc_top, socmap

_ROOT = TOOLS.parent


def _wiring() -> None:
    rtl_soc_top.validate_module_wiring(_ROOT)
    sources = rtl_soc_top.soc_top_sources()
    ensure("rtl/vos_scalar_soc_top.sv" in sources, "SoC top missing from source list")
    ensure("rtl/vos_scalar_bus.sv" in sources, "scalar bus missing from source list")
    ensure("rtl/vos_rot_watchdog.sv" in sources, "watchdog missing from source list")


def _watchdog_roster() -> None:
    def resolve(roster: object) -> int:
        source = json.dumps({"platform": {"core_roster": roster}})
        with sandbox_tree({socmap.COMPOSITION: source}) as root:
            return rtl_soc_top.watchdog_hart(root)

    core = {"hartid": 1, "class": "CoreClass_C"}
    rot = {"hartid": 65535, "class": "CoreClass_RoT"}
    for hart in (0, 27, 65535):
        row = {**rot, "hartid": hart}
        for roster in ([row, core], [core, row]):
            ensure(resolve(roster) == hart, "management identity depends on roster order")
    for bad in (None, [], [core], [core, rot, rot], [rot, {**rot, "hartid": 0}],
                [rot, {**core, "hartid": 65535}], [rot, {**core, "class": "RoT"}],
                [rot, 0], [rot, {}], [{**rot, "hartid": True}], [{**rot, "hartid": -1}],
                [{**rot, "hartid": 65536}]):
        try:
            resolve(bad)
        except ValueError as error:
            ensure("watchdog" in str(error), f"unexpected roster error: {error}")
        else:
            raise AssertionError(f"accepted invalid watchdog roster: {bad!r}")


def _io_reference() -> None:
    tree = bytes.fromhex("d00dfeed") + bytes(range(251))
    source = io_compare.probe(_ROOT, 4096, 20480, tree)
    sections, symbols, _ = asm.Assembler(source, "probe.s").assemble()
    section, address = symbols["mirror"]
    data = next(part for part in sections if part.name == section)
    ensure(data.data[address - data.addr:] == tree.ljust(16384, b"\0"),
           "the ELF must compare every byte through the final padding word")
    for start, end, blob in ((4096, 20480, b""), (4096, 20480, b"????"), (4096, 4104, tree),
                              (4097, 20480, tree), (4096, 20479, tree), (4096, 4096, tree)):
        try:
            io_compare.probe(_ROOT, start, end, blob)
        except ValueError:
            pass
        else:
            raise AssertionError("invalid tree or provider bounds accepted")


def cases() -> list[Case]:
    return [
        Case("rtl_soc_top_wiring", _wiring),
        Case("watchdog_hart_binding", _watchdog_roster),
        Case("real_io_reference", _io_reference),
    ]
