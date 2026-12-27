# SPDX-License-Identifier: Apache-2.0
"""Structural checks for [vos_scalar_soc_top.sv](../../rtl/vos_scalar_soc_top.sv)."""

from tests.harness import TOOLS, Case, ensure
from vos import asm, io_compare, rtl_soc_top

_ROOT = TOOLS.parent


def _wiring() -> None:
    rtl_soc_top.validate_module_wiring(_ROOT)
    sources = rtl_soc_top.soc_top_sources()
    ensure("rtl/vos_scalar_soc_top.sv" in sources, "SoC top missing from source list")
    ensure("rtl/vos_scalar_bus.sv" in sources, "scalar bus missing from source list")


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
        Case("real_io_reference", _io_reference),
    ]
