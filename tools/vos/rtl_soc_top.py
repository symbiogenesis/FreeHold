# SPDX-License-Identifier: Apache-2.0
"""Verilator check and mutation controls for [vos_scalar_soc_top.sv](../../rtl/vos_scalar_soc_top.sv)."""

import shlex
import subprocess
import tempfile
from pathlib import Path

from vos import config, coreclass, device_registers, device_regs, env, sailbundle, socmap


def watchdog_hart(root: Path) -> int:
    """Resolve the sole management ID from the [roster](../../model/model/core/core_class.sail#core_roster_lookup)."""
    roster = config.value(root / socmap.COMPOSITION, "platform", "core_roster")
    if not isinstance(roster, list) or not roster:
        raise ValueError("expected a nonempty watchdog hart roster")
    by_id: dict[int, str] = {}
    for entry in roster:
        hart = entry.get("hartid") if isinstance(entry, dict) else None
        name = entry.get("class") if isinstance(entry, dict) else None
        if (not isinstance(hart, int) or isinstance(hart, bool) or not 0 <= hart < 1 << 16
                or hart in by_id or not isinstance(name, str)
                or name not in {f"CoreClass_{token}" for token in coreclass.CLASSES}):
            raise ValueError("invalid or duplicate watchdog hart roster entry")
        by_id[hart] = name
    management = [hart for hart, name in by_id.items() if name == "CoreClass_RoT"]
    if len(management) != 1:
        raise ValueError("expected exactly one watchdog management hart")
    return management[0]


def run_mutations(root: Path, binary: str, sources: tuple[str, ...], flags: tuple[str, ...],
                  args: tuple[str, ...]) -> list[str]:
    """Compile and execute targeted RTL defect mutants; every mutant must be killed (not stillborn)."""
    mutants: list[tuple[str, str, str, str]] = [
        ("stop_edge", "rtl/vos_scalar_soc_top.sv",
         ".stop_i(rot_fail_stop_o)", ".stop_i(stopped_q)"),
        ("stop_latch", "rtl/vos_scalar_soc_top.sv",
         ".stop_i(rot_fail_stop_o)", ".stop_i(fail_stop_i)"),
        ("stop_request", "rtl/vos_scalar_soc_top.sv",
         "assign rot_fail_stop_o = fail_stop_i || stopped_q;", "assign rot_fail_stop_o = fail_stop_i;"),
        ("stop_dispatch", "rtl/vos_scalar_bus.sv",
         "!stop_i && state_q == Execute", "state_q == Execute"),
        ("stop_result", "rtl/vos_scalar_bus.sv",
         "{LoadTag, LoadResult, DeviceResult}", "{LoadTag, DeviceResult}"),
        ("stop_uart", "rtl/vos_scalar_bus.sv",
         "tx_valid && !stop_i", "tx_valid"),
        ("stop_block", "rtl/vos_scalar_bus.sv",
         ".step_i(step_i && !stop_i)", ".step_i(step_i)"),
        ("stop_sync", "rtl/vos_rot_watchdog.sv",
         "if (stop_sync_q[1] ||", "if (stop_sync_q[0] ||"),
        ("bite_lost", "rtl/vos_rot_watchdog.sv",
         "if (stop_sync_q[1] ||", "if (1'b0 ||"),
        ("challenge_reused", "rtl/vos_rot_watchdog.sv",
         "challenge_o <= next_challenge;", "if (arm_o) challenge_o <= next_challenge;"),
        ("window_short", "rtl/vos_rot_watchdog.sv",
         "ticks_o >= 64'(Early)", "ticks_o > 64'(Early)"),
        ("watchdog_holder", "rtl/vos_rot_watchdog.sv",
         "32'(req_hart_i) == RotHart", "1'b1"),
        ("watchdog_grant", "rtl/vos_rot_watchdog.sv",
         "&& req_authorized_i &&", "&& 1'b1 &&"),
        ("watchdog_decode", "rtl/vos_rot_watchdog.sv",
         "WATCHDOG_TICKS_OFFSET: read_data = ticks_o;", "WATCHDOG_TICKS_OFFSET: read_data = challenge_o;"),
        ("watchdog_stall", "rtl/vos_rot_watchdog.sv",
         "req_valid_i && req_ready_o", "req_valid_i && !reset_i"),
        (
            "dtb_hit_forced_true",
            "rtl/vos_scalar_soc_top.sv",
            "dtb_present = 1'b0;",
            "dtb_present = 1'b1;",
        ),
        (
            "dtb_write_data_zeroed",
            "rtl/vos_scalar_soc_top.sv",
            "dtb_data = dtb_rom_i[offset[DtbIdxBits+2:3]];",
            "dtb_data = 64'hdead_beef_dead_beef;",
        ),
        (
            "dtb_word_offset_ignored",
            "rtl/vos_scalar_soc_top.sv",
            "if (offset[2:0] == 3'b000 && (offset >> 3) < 64'(DtbWords)) begin",
            "if (offset[2:0] == 3'b000) begin",
        ),
        (
            "dtb_present_forced_high",
            "rtl/vos_scalar_soc_top.sv",
            ".dtb_present_i(dtb_present),",
            ".dtb_present_i(1'b1),",
        ),
    ]
    killed: list[str] = []
    owner = root / "model/c_emulator"
    equiv = env.load(toolchain=False).lane_root / "cheri-equiv"
    equiv.mkdir(parents=True, exist_ok=True)
    for name, rel_path, target, replacement in mutants:
        original = (root / rel_path).read_text(encoding="utf-8")
        if original.count(target) != 1:
            raise ValueError(f"mutant anchor missing for {name} in {rel_path}")
        mutated = original.replace(target, replacement, 1)
        with tempfile.TemporaryDirectory(prefix=f"soc-mut-{name}-", dir=equiv) as tmp:
            work = Path(tmp)
            mut_file = work / Path(rel_path).name
            mut_file.write_text(mutated, encoding="utf-8")
            mut_sources = tuple(str(mut_file) if src == rel_path else str(root / src) for src in sources)
            build = subprocess.run([
                binary, "--cc", "--exe", "--build", "-j", "2", "-Wall",
                "-Wno-UNUSEDPARAM", "-Wno-UNUSEDSIGNAL", "--top-module", "vos_scalar_soc_top",
                "-CFLAGS", shlex.join(("-std=c++20", f"-I{owner}")),
                *flags, "--Mdir", str(work / "obj"),
                *mut_sources, str(owner / "blkdev_image.cpp"),
            ], cwd=work, capture_output=True, text=True, check=False)
            if build.returncode != 0:
                raise RuntimeError(f"stillborn mutant {name}: {build.stdout}{build.stderr}")
            ran = subprocess.run([str(work / "obj/Vvos_scalar_soc_top"), str(work), *args],
                                 cwd=work, capture_output=True, text=True, check=False)
            if ran.returncode == 0:
                raise AssertionError(f"SURVIVOR mutant {name}: testbench accepted defect")
            reason = {"dtb_write_data_zeroed": "DTB word 0 read mismatch",
                      "stop_edge": "SRAM issue on stop edge",
                      "stop_latch": "SRAM issue after stop",
                      "stop_request": "missing stop request",
                      "stop_dispatch": "endpoint reached during stop",
                      "stop_result": "wrong stopped read reply",
                      "stop_uart": "character transfer during stop",
                      "stop_block": "block progress during stop",
                      "stop_sync": "bypassed slow-clock synchronizer",
                      "bite_lost": "lost synchronized stop",
                      "watchdog_holder": "watchdog access refusal",
                      "watchdog_grant": "watchdog access refusal",
                      "watchdog_decode": "watchdog register data",
                      "watchdog_stall": "watchdog reissued during stall",
                      "challenge_reused": "stale watchdog challenge",
                      "window_short": "refused in-window pet"}.get(name, "a missing ROM word must fail")
            if ran.returncode != 1 or ran.stderr.strip() != f"FAIL vos_scalar_soc_top: {reason}":
                raise RuntimeError(f"unexpected failure for {name}: {ran.returncode} {ran.stdout}{ran.stderr}")
            killed.append(name)
    return killed


def soc_top_sources() -> tuple[str, ...]:
    return (
        socmap.ARTIFACT,
        device_regs.ARTIFACT,
        device_registers.RTL_ARTIFACT,
        "rtl/vos_cheri_pkg.sv",
        "rtl/vos_soc_decode.sv",
        "rtl/vos_uart.sv",
        "rtl/vos_block_device.sv",
        "rtl/vos_revocation.sv",
        "rtl/vos_device_route.sv",
        "rtl/vos_device_port.sv",
        "rtl/vos_sram_fifo.sv",
        "rtl/vos_sram_path.sv",
        "rtl/vos_scalar_bus.sv",
        "rtl/vos_rot_watchdog.sv",
        "rtl/vos_scalar_soc_top.sv",
        "tools/cheri-equiv/vos_soc_top_test.cpp",
    )


def check_generated_registers(root: Path) -> None:
    """Verify generated RTL register offsets match their JSON owner."""
    offsets = device_registers.render(
        root, device_registers.RTL_ARTIFACT, device_registers.read(root)
    ).encode("utf-8")
    if (root / device_registers.RTL_ARTIFACT).read_bytes() != offsets:
        raise ValueError(f"{device_registers.RTL_ARTIFACT}: differs from its owners")


def validate_module_wiring(root: Path) -> None:
    """Host-runnable structural check verifying `vos_scalar_soc_top.sv` binds required subsystems."""
    text = (root / "rtl/vos_scalar_soc_top.sv").read_text(encoding="utf-8")
    for token in ("vos_scalar_bus", "fail_stop_i", ".stop_i(rot_fail_stop_o)", "dtb_rom_i", "dtb_read_o", "dtb_addr_o",
                  "dtb_present_i", "dtb_hit_o", "backend_tear_o", "raw_tag_o", "vos_rot_watchdog",
                  ".scalar_stop_i(stopped_q)", ".bite_o(rot_bite_o)"):
        if token not in text:
            raise ValueError(f"vos_scalar_soc_top.sv missing expected port/binding {token!r}")
    bundle = sailbundle.load(root)
    if (root / socmap.ARTIFACT).read_bytes() != socmap.emit(root, bundle).encode("utf-8"):
        raise ValueError("vos_soc_map_pkg.sv is stale relative to composition")
