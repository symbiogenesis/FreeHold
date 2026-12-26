# SPDX-License-Identifier: Apache-2.0
"""Structural checks for [vos_scalar_soc_top.sv](../../rtl/vos_scalar_soc_top.sv)."""

from tests.harness import TOOLS, Case, ensure
from vos import rtl_soc_top

_ROOT = TOOLS.parent


def _wiring() -> None:
    rtl_soc_top.validate_module_wiring(_ROOT)
    sources = rtl_soc_top.soc_top_sources()
    ensure("rtl/vos_scalar_soc_top.sv" in sources, "SoC top missing from source list")
    ensure("rtl/vos_scalar_bus.sv" in sources, "scalar bus missing from source list")


def cases() -> list[Case]:
    return [
        Case("rtl_soc_top_wiring", _wiring),
    ]
