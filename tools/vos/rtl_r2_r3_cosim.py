# SPDX-License-Identifier: Apache-2.0
"""R2d Verilator extended v2 RVFI frame, mutation-kill, and F-470 BMC verification helpers."""

import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from vos import corpus, env

EXT_WRITER = "tools/rvfi-harness/vos_rvfi_frame_v2_ext.sv"
EXT_PKG = "tools/rvfi-harness/vos_rvfi_frame_v2_pkg.sv"
EXT_TB = "tools/rvfi-harness/vos_rvfi_frame_v2_trap_tb.sv"
BMC_M = "tools/rvfi-harness/vos_bmc_m_results.sv"
BMC_BIT = "tools/rvfi-harness/vos_bmc_bit_results.sv"


def _s64(val: int) -> int:
    val &= 0xFFFFFFFFFFFFFFFF
    return val - 0x10000000000000000 if val >= 0x8000000000000000 else val


def _s32(val: int) -> int:
    val &= 0xFFFFFFFF
    return val - 0x100000000 if val >= 0x80000000 else val


def _sext32(val: int) -> int:
    val &= 0xFFFFFFFF
    return (val | 0xFFFFFFFF00000000) if (val & 0x80000000) else val


def _cdiv(a: int, b: int) -> int:
    """Truncate-toward-zero integer division matching RV64M."""
    sign = -1 if (a < 0) ^ (b < 0) else 1
    return sign * (abs(a) // abs(b))


def _crem(a: int, b: int) -> int:
    return a - _cdiv(a, b) * b


def oracle_m(rs1: int, rs2: int) -> tuple[int, int, int, int, int]:
    """Independent Python RV64M oracle for (div, rem, divw, remw, remuw)."""
    u1, u2 = rs1 & 0xFFFFFFFFFFFFFFFF, rs2 & 0xFFFFFFFFFFFFFFFF
    s1, s2 = _s64(u1), _s64(u2)
    min64 = -0x8000000000000000
    if u2 == 0:
        div_r, rem_r = 0xFFFFFFFFFFFFFFFF, u1
    elif s1 == min64 and s2 == -1:
        div_r, rem_r = 0x8000000000000000, 0
    else:
        div_r = _cdiv(s1, s2) & 0xFFFFFFFFFFFFFFFF
        rem_r = _crem(s1, s2) & 0xFFFFFFFFFFFFFFFF

    uw1, uw2 = u1 & 0xFFFFFFFF, u2 & 0xFFFFFFFF
    sw1, sw2 = _s32(uw1), _s32(uw2)
    min32 = -0x80000000
    if uw2 == 0:
        divw_r, remw_r, remuw_r = _sext32(0xFFFFFFFF), _sext32(uw1), _sext32(uw1)
    elif sw1 == min32 and sw2 == -1:
        divw_r, remw_r = _sext32(0x80000000), 0
        remuw_r = _sext32(uw1 % uw2)
    else:
        divw_r = _sext32(_cdiv(sw1, sw2))
        remw_r = _sext32(_crem(sw1, sw2))
        remuw_r = _sext32(uw1 % uw2)
    return div_r, rem_r, divw_r, remw_r, remuw_r


def oracle_bit(rs1: int, rs2: int) -> tuple[int, int, int, int]:
    """Independent Python oracle for (xperm4, xperm8, czero.eqz, czero.nez)."""
    u1, u2 = rs1 & 0xFFFFFFFFFFFFFFFF, rs2 & 0xFFFFFFFFFFFFFFFF
    x4 = 0
    for lane in range(16):
        idx = (u2 >> (4 * lane)) & 0xF
        nib = (u1 >> (4 * idx)) & 0xF
        x4 |= nib << (4 * lane)
    x8 = 0
    for lane in range(8):
        idx = (u2 >> (8 * lane)) & 0xFF
        byt = ((u1 >> (8 * idx)) & 0xFF) if idx < 8 else 0
        x8 |= byt << (8 * lane)
    c_eqz = 0 if u2 == 0 else u1
    c_nez = u1 if u2 == 0 else 0
    return x4, x8, c_eqz, c_nez


def parse_ext_frame(text: str) -> dict[str, Any]:
    """Parse an extended v2 frame stream including `U` console bytes and `H` HTIF records."""
    lines = text.splitlines()
    if not lines or not lines[0].startswith("vos-rtl-rvfi 2 "):
        raise ValueError("missing vos-rtl-rvfi 2 header")
    retirements: list[dict[str, Any]] = []
    console = bytearray()
    htif_events: list[int] = []
    current: dict[str, Any] | None = None
    trailer: tuple[int, int] | None = None
    total_effects = 0
    for line in lines[1:]:
        parts = line.split()
        if not parts:
            continue
        kind = parts[0]
        if kind == "P":
            if len(parts) != 7:
                raise ValueError(f"malformed P line: {line!r}")
            current = {
                "order": int(parts[1], 16),
                "pc": int(parts[2], 16),
                "next_pc": int(parts[3], 16),
                "insn": int(parts[4], 16),
                "trap": int(parts[5]),
                "effect_count": int(parts[6]),
                "effects": [],
            }
            retirements.append(current)
        elif kind == "D":
            if current is None or len(parts) < 4:
                raise ValueError(f"malformed D line: {line!r}")
            current["effects"].append(parts[3:])
            total_effects += 1
        elif kind == "U":
            if len(parts) != 2:
                raise ValueError(f"malformed U line: {line!r}")
            console.append(int(parts[1], 16))
        elif kind == "H":
            if len(parts) != 2:
                raise ValueError(f"malformed H line: {line!r}")
            htif_events.append(int(parts[1], 16))
        elif kind == "E":
            if len(parts) != 3:
                raise ValueError(f"malformed E trailer: {line!r}")
            trailer = (int(parts[1]), int(parts[2]))
        else:
            raise ValueError(f"unknown frame record: {line!r}")
    if trailer is None:
        raise ValueError("missing E trailer")
    if trailer != (len(retirements), total_effects):
        raise ValueError(f"trailer {trailer} != observed {(len(retirements), total_effects)}")
    for ret in retirements:
        if len(ret["effects"]) != ret["effect_count"]:
            raise ValueError(f"effect count mismatch at order {ret['order']}")
    return {
        "retirements": retirements,
        "console": bytes(console),
        "htif": htif_events,
        "trailer": trailer,
    }


def _verify_expected_ext(parsed: dict[str, Any]) -> None:
    rets = parsed["retirements"]
    if len(rets) != 3:
        raise ValueError(f"expected 3 retirements, got {len(rets)}")
    # 0: 31-register cclear
    if rets[0]["effect_count"] != 31 or any(e[0] != "X" for e in rets[0]["effects"]):
        raise ValueError("cclear retirement lost register effects")
    # 1: 8-beat cbo.zero
    if rets[1]["effect_count"] != 8 or any(e[0] != "W" or e[2] != "8" for e in rets[1]["effects"]):
        raise ValueError("cbo.zero retirement lost memory write beats")
    # 2: capability fault trap with mtval=0x142 and T 0 28
    if rets[2]["trap"] != 1 or rets[2]["effect_count"] != 4:
        raise ValueError("trap retirement malformed")
    if ["C", "343", "142"] not in rets[2]["effects"]:
        # Accept zero-padded hex formatting too.
        mtvals = [e for e in rets[2]["effects"] if e[0] == "C" and int(e[1], 16) == 0x343]
        if len(mtvals) != 1 or int(mtvals[0][2], 16) != 0x142:
            raise ValueError(f"trap mtval mismatch: {rets[2]['effects']}")
    if not any(e[0] == "T" and e[1] == "0" and e[2] == "28" for e in rets[2]["effects"]):
        raise ValueError(f"missing T 0 28 trap record: {rets[2]['effects']}")
    if parsed["console"] != b"OK":
        raise ValueError(f"expected UART console b'OK', got {parsed['console']!r}")
    if parsed["htif"] != [1]:
        raise ValueError(f"expected HTIF [1], got {parsed['htif']!r}")


def _find_verilator() -> str:
    pinned = Path("/root/build/toolchains/verilator-5.054/bin/verilator")
    if pinned.is_file():
        return str(pinned)
    found = shutil.which("verilator")
    if found is None:
        raise FileNotFoundError("verilator not found")
    return found


def run_ext_frame_and_mutants(root: Path) -> dict[str, Any]:
    """Run Verilator 5.054 on the extended v2 writer + 5 compiled mutation kills."""
    root = root.resolve()
    verilator = _find_verilator()
    lane = env.load(toolchain=False).lane_root / "r2-r3-cosim"
    lane.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="ext-v2-", dir=lane) as tmp:
        work = Path(tmp)
        frame = work / "clean.frame"
        build = subprocess.run([
            verilator, "--binary", "-j", "2", "--timescale", "1ns/1ps", "-Wall",
            "-Wno-UNUSEDPARAM", "-Wno-UNUSEDSIGNAL", "--top-module", "vos_rvfi_frame_v2_trap_tb",
            "--Mdir", str(work / "obj"),
            str(root / EXT_PKG), str(root / EXT_WRITER), str(root / EXT_TB),
        ], cwd=work, capture_output=True, text=True, check=False)
        if build.returncode != 0:
            raise RuntimeError(f"ext frame build failed: {build.stdout}{build.stderr}")
        exe = str(work / "obj/Vvos_rvfi_frame_v2_trap_tb")
        ran = subprocess.run([exe, f"+frame={frame}"], cwd=work, capture_output=True, text=True, check=False)
        if ran.returncode != 0:
            raise RuntimeError(f"ext frame sim failed: {ran.stdout}{ran.stderr}")
        parsed = parse_ext_frame(frame.read_text(encoding="utf-8"))
        _verify_expected_ext(parsed)

        # Unattached-effect runtime refusal control.
        bad = subprocess.run([exe, f"+frame={work / 'bad.frame'}", "+unattached-effect"],
                             cwd=work, capture_output=True, text=True, check=False)
        if bad.returncode == 0:
            raise AssertionError("unattached-effect control must abort")

    mutants = [
        ("drop_trap_record", EXT_WRITER,
         'Trap: return $sformatf("T %0d %0d", effect.value[63], effect.value[62:0]);',
         'Trap: return "X 0 0 0";'),
        ("swap_mtval_zero", EXT_TB,
         "effects[0][2] = '{kind: CsrWrite, index: 12'h343, value: 512'h0000000000000142, default: '0};",
         "effects[0][2] = '{kind: CsrWrite, index: 12'h343, value: 512'h0000000000000000, default: '0};"),
        ("truncate_cbo_zero", EXT_TB,
         "effect_count[0] = 32'd8;",
         "effect_count[0] = 32'd7;"),
        ("omit_cclear_reg", EXT_TB,
         "effect_count[0] = 32'd31;",
         "effect_count[0] = 32'd30;"),
        ("drop_uart_tx", EXT_WRITER,
         '$fwrite(fd, "U %02X\\n", uart_tx_data_i);',
         '// dropped uart byte'),
    ]
    killed: list[str] = []
    for name, rel, target, replacement in mutants:
        original = (root / rel).read_text(encoding="utf-8")
        if target not in original:
            raise ValueError(f"mutant anchor missing: {name}")
        with tempfile.TemporaryDirectory(prefix=f"ext-mut-{name}-", dir=lane) as tmp:
            work = Path(tmp)
            mut_file = work / Path(rel).name
            mut_file.write_text(original.replace(target, replacement, 1), encoding="utf-8")
            sources = [str(root / EXT_PKG),
                       str(mut_file if rel == EXT_WRITER else root / EXT_WRITER),
                       str(mut_file if rel == EXT_TB else root / EXT_TB)]
            b = subprocess.run([
                verilator, "--binary", "-j", "2", "--timescale", "1ns/1ps", "-Wall",
                "-Wno-UNUSEDPARAM", "-Wno-UNUSEDSIGNAL", "--top-module", "vos_rvfi_frame_v2_trap_tb",
                "--Mdir", str(work / "obj"), *sources,
            ], cwd=work, capture_output=True, text=True, check=False)
            if b.returncode != 0:
                raise RuntimeError(f"stillborn mutant {name}: {b.stdout}{b.stderr}")
            r = subprocess.run([str(work / "obj/Vvos_rvfi_frame_v2_trap_tb"), f"+frame={work / 'm.frame'}"],
                               cwd=work, capture_output=True, text=True, check=False)
            if r.returncode != 0:
                killed.append(name)
                continue
            try:
                _verify_expected_ext(parse_ext_frame((work / "m.frame").read_text(encoding="utf-8")))
            except ValueError:
                killed.append(name)
                continue
            raise AssertionError(f"SURVIVOR mutant: {name}")
    return {"passed": True, "retirements": len(parsed["retirements"]),
            "effects": parsed["trailer"][1], "killed_mutants": killed}


def run_bmc_oracle_checks(root: Path) -> dict[str, Any]:
    """Verify F-470 RV64M and bitmanip RTL modules in Verilator 5.054 against Python oracles."""
    root = root.resolve()
    verilator = _find_verilator()
    lane = env.load(toolchain=False).lane_root / "r2-r3-cosim"
    lane.mkdir(parents=True, exist_ok=True)
    pairs = [
        (0, 0), (0, 1), (1, 0), (6, 3), (0xFFFFFFFFFFFFFFFA, 3),  # -6 / 3
        (0xFFFFFFFFFFFFFFF9, 0xFFFFFFFFFFFFFFFE),  # -7 / -2
        (7, 0xFFFFFFFFFFFFFFFE),  # 7 / -2
        (0x8000000000000000, 0xFFFFFFFFFFFFFFFF),  # INT64_MIN / -1
        (0x8000000000000000, 2),
        (0x0000000080000000, 0x00000000FFFFFFFF),  # INT32_MIN / -1
        (0x0000000100000000, 0x0000000000000000),  # nonzero high word, zero low word
        (0xFFFFFFFFFFFFFFF9, 0x0000000100000000),  # -7 remw (low word 0)
        (0x0123456789ABCDEF, 0x0001020304050607),
        (0xFEDCBA9876543210, 0x08090A0B0C0D0E0F),
        (0xDEADBEEFCAFEBABE, 0x13579BDF02468ACE),
    ]
    checks = 0
    with tempfile.TemporaryDirectory(prefix="bmc-oracle-", dir=lane) as tmp:
        work = Path(tmp)
        lines = []
        for a, b in pairs:
            dm = oracle_m(a, b)
            db = oracle_bit(a, b)
            lines.append(
                f"    check_m(64'h{a:016x}, 64'h{b:016x}, 64'h{dm[0]:016x}, 64'h{dm[1]:016x}, "
                f"64'h{dm[2]:016x}, 64'h{dm[3]:016x}, 64'h{dm[4]:016x});\n"
                f"    check_b(64'h{a:016x}, 64'h{b:016x}, 64'h{db[0]:016x}, 64'h{db[1]:016x}, "
                f"64'h{db[2]:016x}, 64'h{db[3]:016x});"
            )
            checks += 9
        tb = work / "bmc_all_tb.sv"
        tb.write_text(
            "module bmc_all_tb;\n"
            "  logic [63:0] rs1, rs2, dr, rr, dwr, rwr, ruwr, x4, x8, ce, cn;\n"
            "  vos_bmc_m_results m(.rs1, .rs2, .div_result(dr), .rem_result(rr), "
            ".divw_result(dwr), .remw_result(rwr), .remuw_result(ruwr));\n"
            "  vos_bmc_bit_results b(.rs1, .rs2, .xperm4_result(x4), .xperm8_result(x8), "
            ".czero_eqz_result(ce), .czero_nez_result(cn));\n"
            "  task automatic check_m(logic [63:0] a, logic [63:0] c, "
            "logic [63:0] ed, logic [63:0] er, logic [63:0] edw, logic [63:0] erw, logic [63:0] eruw);\n"
            "    rs1 = a; rs2 = c; #1;\n"
            "    if (!(dr === ed && rr === er && dwr === edw && rwr === erw && ruwr === eruw)) "
            "$fatal(1, \"M mismatch\");\n"
            "  endtask\n"
            "  task automatic check_b(logic [63:0] a, logic [63:0] c, "
            "logic [63:0] ex4, logic [63:0] ex8, logic [63:0] ece, logic [63:0] ecn);\n"
            "    rs1 = a; rs2 = c; #1;\n"
            "    if (!(x4 === ex4 && x8 === ex8 && ce === ece && cn === ecn)) "
            "$fatal(1, \"BIT mismatch\");\n"
            "  endtask\n"
            "  initial begin\n" + "\n".join(lines) + "\n    $finish;\n  end\nendmodule\n",
            encoding="utf-8",
        )
        b = subprocess.run([
            verilator, "--binary", "-j", "2", "--timescale", "1ns/1ps", "-Wall",
            "-Wno-UNUSEDPARAM", "-Wno-UNUSEDSIGNAL", "--top-module", "bmc_all_tb",
            "--Mdir", str(work / "obj"), str(root / BMC_M), str(root / BMC_BIT), str(tb),
        ], cwd=work, capture_output=True, text=True, check=False)
        if b.returncode != 0:
            raise RuntimeError(f"bmc oracle build failed: {b.stdout}{b.stderr}")
        r = subprocess.run([str(work / "obj/Vbmc_all_tb")], cwd=work, capture_output=True, text=True, check=False)
        if r.returncode != 0:
            raise AssertionError(f"bmc oracle sim failed: {r.stdout}{r.stderr}")
    return {"passed": True, "pairs": len(pairs), "assertions": checks}


def corpus_member_count(root: Path) -> int:
    import json
    manifest = json.loads((root / "corpus/manifest.json").read_text(encoding="utf-8"))
    members = manifest["members"] if isinstance(manifest, dict) and "members" in manifest else manifest
    _ = corpus.find_root
    return len(members)
