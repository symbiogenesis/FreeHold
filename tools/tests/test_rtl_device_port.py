# SPDX-License-Identifier: Apache-2.0
"""Host controls for the mapped device simulation's composition bindings."""

import json
from argparse import Namespace
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from tests.harness import TOOLS, Case, ensure, sandbox_tree
from vos import jsonc, socmap
from vos.cli import rtl


def _fixture() -> None:
    # A different geometry, backing and three distinct service times detect
    # use of the standalone defaults or a transposition in the build driver.
    platform = {
        "instructions_per_tick": 1,
        "uart": {"supported": True, "base": 4096, "size": 64},
        "revocation": {"supported": True, "base": 16384, "interval_base": 32768, "interval_size": 4096},
        "blkdev": {"supported": True, "base": 8192, "size": 512, "block_bytes": 16,
                   "block_count": 3, "backing": list(range(48)),
                   "read_steps": 9, "write_steps": 8, "flush_steps": 7},
    }
    content = json.dumps({"platform": platform, "memory": {"physaddr_bits": 36}})
    with sandbox_tree({socmap.COMPOSITION: content}) as root:
        flags, args = rtl._port_fixture(root, 128)
    ensure(flags == ("-GBlockBytes=16", "-GBlockCount=3", "-GReadSteps=9",
                     "-GWriteSteps=8", "-GFlushSteps=7"), "RTL parameters do not follow composition")
    ensure(args == ("4096", "64", "8192", "512", "16", "3", "9", "8", "7", bytes(range(48)).hex(),
                    "16384", "128", "32768", "4096"),
           "testbench did not receive the complete ordered fixture")


def _refusals() -> None:
    base = (TOOLS.parent / socmap.COMPOSITION).read_text(encoding="utf-8")
    for device, key, replacement, reason in (
        ("uart", "supported", False, "mapped UART"),
        ("uart", "base", 1 << 63, "port widths"),
        ("uart", "base", None, "overlap"),
        ("blkdev", "size", 1 << 32, "port widths"),
        ("blkdev", "backing", [], "backing"),
        ("blkdev", "write_steps", True, "write_steps"),
        ("blkdev", "read_steps", 1 << 32, "bounded"),
        ("revocation", "supported", False, "revocation"),
        ("revocation", "base", None, "revocation"),
        ("revocation", "interval_size", 32832, "revocation"),
    ):
        data = json.loads(jsonc.strip_comments(base))
        platform = data["platform"]
        platform[device][key] = platform["blkdev"]["base"] if replacement is None else replacement
        with sandbox_tree({socmap.COMPOSITION: json.dumps(data)}) as root:
            try:
                rtl._port_fixture(root, 512)
            except ValueError as exc:
                ensure(reason in str(exc), f"unexpected {device}.{key} refusal: {exc}")
            else:
                raise AssertionError(f"accepted invalid {device}.{key}")


def _stale_map() -> None:
    output = StringIO()
    with (patch.object(rtl, "_check_device_registers"), patch.object(socmap, "emit", return_value="stale"),
          patch.object(rtl, "_image_bench") as launch, redirect_stdout(output)):
        result = rtl.cmd_device_port_check(Namespace())
    ensure(result == 1 and socmap.ARTIFACT in output.getvalue() and not launch.called,
           "stale routing must refuse before simulation")
    output = StringIO()
    with (patch.object(socmap, "emit", return_value="stale"), patch.object(rtl, "_run_bench") as bench,
          redirect_stdout(output)):
        result = rtl.cmd_sramcheck(Namespace())
    ensure(result == 1 and socmap.ARTIFACT in output.getvalue() and not bench.called,
           "stale memory placement must refuse before SRAM simulation")


def _scalar_bus() -> None:
    with (patch.object(rtl, "_check_device_registers") as registers, patch.object(rtl, "_image_bench",
          return_value=0) as launch):
        result = rtl.cmd_scalar_bus_check(Namespace())
    ensure(result == 0 and registers.call_count == 1 and launch.call_count == 1,
           "scalar bus must check device owners before simulation")
    root, top, sources = launch.call_args.args
    ensure(top == "vos_scalar_bus" and all(file in sources for file in (
        *rtl.DEVICE_SOURCES, *rtl.SRAM_SOURCES, rtl.SCALAR_BUS, "tools/cheri-equiv/vos_scalar_bus_test.cpp",
    )), "missing integrated scalar bus source")
    owner = json.loads(jsonc.strip_comments((root / socmap.COMPOSITION).read_text(encoding="utf-8")))
    bounds = (str(int(owner["memory"]["dtb_address"]["value"], 0)), str(owner["platform"]["boot_rom"]["base"]))
    ensure(launch.call_args.kwargs["args"][-2:] == bounds, "wrong device tree placement")
    with (patch.object(rtl, "_check_device_registers"), patch.object(socmap, "dtb_address", return_value=1),
          patch.object(rtl, "_check_soc_map"), patch.object(rtl, "_image_bench") as launch,
          redirect_stdout(StringIO())):
        result = rtl.cmd_scalar_bus_check(Namespace())
    ensure(result == 1 and not launch.called, "accepted partial device tree word")


def cases() -> list[Case]:
    return [Case("mapped-fixture-parameters", _fixture),
            Case("invalid-mapped-compositions", _refusals),
            Case("stale-map-refuses-before-simulation", _stale_map),
            Case("scalar-bus-and-dtb", _scalar_bus)]
