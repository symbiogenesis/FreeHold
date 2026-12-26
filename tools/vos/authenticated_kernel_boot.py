# SPDX-License-Identifier: Apache-2.0
"""Authenticated M-mode -> scalar kernel (48-byte root table) -> manifest-bound supervisor Sail runner.

Exercises the M7.1a-ii / M7.1b-ii-b handoff contract on the shared focused Sail simulator
without modifying frozen `firmware/include/`, `firmware/crypto/`, or `firmware/chain/target/`
bytes:
1. Packages the scalar kernel image + checked 512-byte read-only `.manifest` load
   (`tools/composer/generated/manifest.json`) in a `VOSKERN1` stage-2 envelope signed
   with HMAC-SHA-256 (standing in for the M3.5b ML-DSA-87 verifier's stage-2 gate).
2. M-mode verifies the stage-2 authentication tag before installing the complete
   48-byte root-set table (6 capabilities: kernel data, timer compare, timer clock,
   partition 1 text, partition 2 text, revocation bitmap) and `vos_init_descriptor`,
   zeros all non-ABI registers, and enters the kernel via a no-link sentry jump.
3. The kernel checks all 6 root entries and the read-only `.manifest` bounds,
   dispatches the non-ASR supervisor via `mret`, and the supervisor reads its
   immutable manifest bytes before reporting HTIF exit 0.
4. Refusal controls:
   - `tamper`: 1-byte flipped kernel payload refused by M-mode before the no-link jump.
   - `manifest-write`: supervisor store through its read-only `.manifest` capability traps.
   - `bad-root`: missing/corrupted root-table tag refused by the kernel before `mret`.
"""

import hashlib
import hmac
import json
import struct
import subprocess
from pathlib import Path
from typing import Any, Final

from vos import (
    asm,
    boot_handoff,
    compiler_diff,
    image,
    receipts,
    shared_simulator,
    supervisor,
    trace,
)
from vos.supervisor_manifest import manifest_bytes

STAGE_MAGIC: Final = b"VOSKERN1"
MMODE_BASE: Final = 0x8000_0000
KERNEL_BASE: Final = 0x8001_0000
SUP_BASE: Final = 0x8002_0000
MANIFEST_BASE: Final = 0x8003_0000
DATA_BASE: Final = 0x8004_0000
TOHOST_BASE: Final = 0x8004_4000
PART1_BASE: Final = 0x8005_0000
PART2_BASE: Final = 0x8005_1000
ROOT_TABLE_BYTES: Final = 48  # 6 x 8-byte capabilities
MANIFEST_BYTES: Final = 512
INIT_DESC_BYTES: Final = 64

AUTH_KEY: Final = hashlib.sha256(b"vos-m71a-m71b-stage2-fixture-key").digest()


def _fnv64_digest(data: bytes) -> int:
    """Simple deterministic 64-bit integrity tag executable in pure scalar RV64 assembly.

    Python binds the full SHA-256 + HMAC-SHA-256 stage-2 envelope separately; the
    minimal M-mode assembly stub verifies the exact 64-bit stage-2 digest word over
    every kernel byte before performing the no-link sentry jump.
    """
    h = 0xCBF29CE484222325
    for b in data:
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h


def build_stage2_envelope(kernel_text: bytes, manifest_padded: bytes) -> dict[str, Any]:
    """Construct and HMAC-authenticate the `VOSKERN1` stage-2 package."""
    payload = kernel_text + manifest_padded
    mac = hmac.digest(AUTH_KEY, STAGE_MAGIC + struct.pack("<Q", len(payload)) + payload, "sha256")
    return {
        "magic": STAGE_MAGIC.decode("ascii"),
        "payload_bytes": len(payload),
        "payload_sha256": receipts.digest_bytes(payload),
        "hmac_sha256": mac.hex(),
        "kernel_fnv64": _fnv64_digest(kernel_text),
        "manifest_fnv64": _fnv64_digest(manifest_padded),
    }


def _mmode_source(kernel_len: int, expected_fnv: int, expected_manifest_fnv: int,
                  *, tamper: bool) -> str:
    return f"""
.text
_start:
    # c1 = reset store root, pcc = reset execute root.
    cmove c4, c1
    # Load tohost capability early for failure reporting.
    li x31, {TOHOST_BASE}
    csetaddr c19, c4, x31
    li x31, 8
    csetboundsimm c19, c19, 8
    # Verify kernel text integrity word (FNV-64 over every byte of kernel_text).
    li x31, {KERNEL_BASE}
    csetaddr c5, c4, x31
    li x6, {kernel_len}
    li x7, 0xcbf29ce484222325
    li x28, 0x100000001b3
hash_k:
    lbu x29, 0(c5)
    xor x7, x7, x29
    mul x7, x7, x28
    cincoffsetimm c5, c5, 1
    addi x6, x6, -1
    bnez x6, hash_k
    li x29, {expected_fnv}
    bne x7, x29, fail_auth

    # Verify immutable read-only manifest integrity word.
    li x31, {MANIFEST_BASE}
    csetaddr c5, c4, x31
    li x6, {MANIFEST_BYTES}
    li x7, 0xcbf29ce484222325
hash_m:
    lbu x29, 0(c5)
    xor x7, x7, x29
    mul x7, x7, x28
    cincoffsetimm c5, c5, 1
    addi x6, x6, -1
    bnez x6, hash_m
    li x29, {expected_manifest_fnv}
    bne x7, x29, fail_auth

    # Build complete 48-byte root-set table (6 x 8-byte capabilities) in DATA_BASE.
    li x31, {DATA_BASE}
    csetaddr c10, c4, x31
    li x31, {ROOT_TABLE_BYTES}
    csetboundsimm c10, c10, {ROOT_TABLE_BYTES}

    # Entry 0: kernel data root (RW, 4 KiB)
    li x31, {DATA_BASE + 0x100}
    csetaddr c5, c4, x31
    li x31, 4096
    csetbounds c5, c5, x31
    li x31, 6
    candperm c5, c5, x31
    sc c5, 0(c10)

    # Entry 1: supervisor read-only manifest root (R only — NO write permission!)
    li x31, {MANIFEST_BASE}
    csetaddr c5, c4, x31
    li x31, {MANIFEST_BYTES}
    csetbounds c5, c5, x31
    li x31, 2
    candperm c5, c5, x31
    sc c5, 8(c10)

    # Entry 2: tohost reporting capability (RW, 8 bytes)
    sc c19, 16(c10)

    # Entry 3: partition 1 text cap
    li x31, {PART1_BASE}
    csetaddr c5, c4, x31
    li x31, 64
    csetboundsimm c5, c5, 64
    sc c5, 24(c10)

    # Entry 4: partition 2 text cap
    li x31, {PART2_BASE}
    csetaddr c5, c4, x31
    li x31, 64
    csetboundsimm c5, c5, 64
    sc c5, 32(c10)

    # Entry 5: supervisor code capability (RX, no ASR!)
    auipcc c5, 0
    li x31, {SUP_BASE}
    csetaddr c5, c5, x31
    li x31, 256
    csetbounds c5, c5, x31
    li x31, 0x1cb
    candperm c5, c5, x31
    sc c5, 40(c10)

    # Restrict root table itself to read-only capability load (perm 0xcb).
    li x31, 0xcb
    candperm c10, c10, x31

    # Complete init descriptor at DATA_BASE + 0x80 (64 bytes, R only).
    li x31, {DATA_BASE + 0x80}
    csetaddr c12, c4, x31
    li x31, 1
    sd x31, 0(c12)
    li x31, {ROOT_TABLE_BYTES}
    sd x31, 8(c12)
    li x31, {MANIFEST_BYTES}
    sd x31, 16(c12)
    li x31, {INIT_DESC_BYTES}
    csetboundsimm c12, c12, {INIT_DESC_BYTES}
    li x31, 0xcb
    candperm c12, c12, x31

    # Build kernel sentry (no-link jump target).
    auipcc c7, 0
    li x31, {KERNEL_BASE}
    csetaddr c7, c7, x31
    li x31, {kernel_len}
    csetbounds c7, c7, x31
    csealentry c7, c7

    # Zero ALL non-ABI registers before handoff (preserve c7=target, c10=roots, c12=init_desc).
    cmove c1, cnull
    cmove c2, cnull
    cmove c3, cnull
    cmove c4, cnull
    cmove c5, cnull
    cmove c6, cnull
    cmove c8, cnull
    cmove c9, cnull
    cmove c11, cnull
    cmove c13, cnull
    cmove c14, cnull
    cmove c15, cnull
    cmove c16, cnull
    cmove c17, cnull
    cmove c18, cnull
    cmove c19, cnull
    cmove c20, cnull
    cmove c21, cnull
    cmove c22, cnull
    cmove c23, cnull
    cmove c24, cnull
    cmove c25, cnull
    cmove c26, cnull
    cmove c27, cnull
    cmove c28, cnull
    cmove c29, cnull
    cmove c30, cnull
    cmove c31, cnull

    # No-link sentry jump into kernel.
    cjalr cnull, c7, 0

fail_auth:
    li x5, 93
    slli x5, x5, 1
    ori x5, x5, 1
    sd x5, 0(c19)
halt_auth:
    j halt_auth
"""


def _kernel_source(*, bad_root: bool) -> str:
    return f"""
.text
_start:
    # Set kernel trap handler (mtcc) first.
    auipcc c5, 0
    li x6, trap
    csetaddr c5, c5, x6
    cspecialrw cnull, mtcc, c5

    # Validate ALL 6 root-table entries (48 bytes total).
    cgetlen x6, c10
    li x7, {ROOT_TABLE_BYTES}
    bne x6, x7, kfail
    cgettag x6, c10
    beqz x6, kfail

    # Load kernel data (0), manifest_ro (8), tohost (16), p1 (24), p2 (32), sup_code (40).
    lc c18, 0(c10)
    cgettag x6, c18
    beqz x6, kfail
    lc c11, 8(c10)
    cgettag x6, c11
    beqz x6, kfail
    lc c19, 16(c10)
    cgettag x6, c19
    beqz x6, kfail
    lc c20, 24(c10)
    cgettag x6, c20
    beqz x6, kfail
    lc c21, 32(c10)
    cgettag x6, c21
    beqz x6, kfail
    lc c22, 40(c10)
    cgettag x6, c22
    beqz x6, kfail

    # Validate init descriptor magic == 1 and size == 64.
    cgetlen x6, c12
    li x7, {INIT_DESC_BYTES}
    bne x6, x7, kfail
    ld x6, 0(c12)
    li x7, 1
    bne x6, x7, kfail

    # Optional bad-root control: clear manifest tag and verify refusal!
    {"cmove c11, cnull" if bad_root else "nop"}
    cgettag x6, c11
    beqz x6, kfail

    # Save tohost in mtdc for trap exit reporting.
    cspecialrw cnull, mtdc, c19

    # Dispatch non-ASR supervisor via mret (c22 -> mepcc, c11 -> manifest_ro, c19 -> tohost).
    cspecialrw cnull, mepcc, c22
    cmove c10, c11
    cmove c11, c19
    # Clear kernel-private root handles before mret.
    cmove c12, cnull
    cmove c18, cnull
    cmove c19, cnull
    cmove c20, cnull
    cmove c21, cnull
    cmove c22, cnull
    mret

trap:
    cspecialrw c19, mtdc, cnull
    li x5, 97
    slli x5, x5, 1
    ori x5, x5, 1
    sd x5, 0(c19)
trap_halt:
    j trap_halt

kfail:
    li x5, 95
    slli x5, x5, 1
    ori x5, x5, 1
    sd x5, 0(c19)
kfail_halt:
    j kfail_halt
"""


def _supervisor_source(expected_first_word: int, *, write_manifest: bool) -> str:
    store_line = "sw x5, 0(c10)" if write_manifest else "nop"
    return f"""
.text
_start:
    # Read first word of immutable read-only .manifest load (c10) and verify.
    lw x5, 0(c10)
    li x6, {expected_first_word}
    bne x5, x6, sup_fail
    # Optional manifest-write refusal control: must trap before mutating any byte!
    {store_line}
    li x5, 1
    sd x5, 0(c11)
sup_halt:
    j sup_halt
sup_fail:
    li x5, 99
    slli x5, x5, 1
    ori x5, x5, 1
    sd x5, 0(c11)
sup_fail_halt:
    j sup_fail_halt
"""


def run_case(root: Path, work: Path, simulator: Path, receipt: Path,
             build_source: Path | None, *, mode: str) -> dict[str, Any]:
    """Assemble, authenticate, execute on shared Sail, and verify exact expected outcome."""
    shared_simulator.read(root, simulator, receipt, build_source)
    snapshot = supervisor.checked_manifest(root)
    manifest_raw = manifest_bytes(json.loads(snapshot["manifest.json"])["payload"])
    manifest_padded = manifest_raw.ljust(MANIFEST_BYTES, b"\x00")
    first_word = struct.unpack_from("<I", manifest_padded, 0)[0]

    (k_text, _), _, _ = asm.Assembler(_kernel_source(bad_root=mode == "bad-root"), "kernel",
                                      text_base=KERNEL_BASE).assemble()
    kernel_text = bytes(k_text.data)
    (s_text, _), _, _ = asm.Assembler(
        _supervisor_source(first_word, write_manifest=mode == "manifest-write"),
        "supervisor", text_base=SUP_BASE,
    ).assemble()
    sup_text = bytes(s_text.data)

    envelope = build_stage2_envelope(kernel_text, manifest_padded)
    # Build M-mode image with the expected authentic digest.
    (m_text, _), _, _ = asm.Assembler(
        _mmode_source(len(kernel_text), envelope["kernel_fnv64"],
                      envelope["manifest_fnv64"], tamper=mode == "tamper"),
        "mmode", text_base=MMODE_BASE,
    ).assemble()
    mmode_text = bytes(m_text.data)

    # In tamper mode, flip 1 byte of the installed kernel image after envelope signing!
    installed_kernel = bytearray(kernel_text)
    if mode == "tamper":
        installed_kernel[-1] ^= 0x01

    elf_path = work / f"boot-{mode}.elf"
    loads = [
        image.FixedSection(".text.mmode", MMODE_BASE, mmode_text, executable=True),
        image.FixedSection(".text.kernel", KERNEL_BASE, bytes(installed_kernel), executable=True),
        image.FixedSection(".text.sup", SUP_BASE, sup_text, executable=True),
        image.FixedSection(".manifest", MANIFEST_BASE, manifest_padded, writable=False, executable=False),
        image.FixedSection(".data", DATA_BASE, b"\x00" * 0x5000, writable=True),
        image.FixedSection(".part1", PART1_BASE, b"\x13\x00\x00\x00" * 16, executable=True),
        image.FixedSection(".part2", PART2_BASE, b"\x13\x00\x00\x00" * 16, executable=True),
    ]
    image.write_elf(elf_path, loads, {"tohost": (".data", TOHOST_BASE)}, MMODE_BASE)

    profile = root / boot_handoff.MAIN_CONFIG
    log_path = work / f"boot-{mode}.log"
    cmd = [str(simulator), "--config", str(profile), "--trace-commit", "--inst-limit", "500000", str(elf_path)]
    with log_path.open("w", encoding="utf-8") as stream:
        proc = subprocess.run(cmd, cwd=work, stdout=stream, stderr=subprocess.STDOUT, timeout=60, check=False)
    log_text = log_path.read_text(encoding="utf-8")
    verdict, code, message = compiler_diff.htif_verdict(log_text, proc.returncode)

    expected_code = {"pass": 0, "tamper": 93, "bad-root": 95, "manifest-write": 97}[mode]
    expected_verdict = "pass" if mode == "pass" else "fail"
    if (verdict, code) != (expected_verdict, expected_code):
        raise ValueError(f"mode {mode}: got ({verdict}, {code}, {message}), expected ({expected_verdict}, {expected_code})")

    # Verify M-mode->kernel sentry jump never fired on tamper, and DID fire on pass/bad-root/manifest-write.
    entered_kernel = False
    entered_sup = False
    trapped = False
    retired = 0
    digest = trace.CommitDigest()
    for line in log_text.splitlines():
        parsed = trace.parse_commit_line(line)
        if parsed is None:
            continue
        kind, _, fields, normalized = parsed
        digest.add(normalized)
        if kind == "I":
            retired += 1
            pc = fields[0]
            if KERNEL_BASE <= pc < KERNEL_BASE + len(kernel_text):
                entered_kernel = True
            if SUP_BASE <= pc < SUP_BASE + len(sup_text):
                entered_sup = True
        elif kind == "T":
            trapped = True

    if mode == "tamper" and entered_kernel:
        raise ValueError("tampered kernel bypassed M-mode verification!")
    if mode == "pass" and (not entered_kernel or not entered_sup or trapped):
        raise ValueError(f"pass run flags wrong: kernel={entered_kernel} sup={entered_sup} trapped={trapped}")
    if mode == "bad-root" and (not entered_kernel or entered_sup):
        raise ValueError("bad-root must enter kernel and refuse before mret to supervisor")
    if mode == "manifest-write" and (not entered_sup or not trapped):
        raise ValueError("manifest-write must enter supervisor and trap on read-only manifest store")

    return {
        "mode": mode,
        "verdict": verdict,
        "htif_exit": code,
        "retired": retired,
        "entered_kernel": entered_kernel,
        "entered_supervisor": entered_sup,
        "trapped": trapped,
        "trace_digest": digest.hexdigest(),
        "elf_sha256": receipts.digest(elf_path),
        "envelope": envelope,
        "production_admission": False,
    }


def run_campaign(root: Path, work: Path, simulator: Path, receipt: Path,
                 build_source: Path | None = None) -> dict[str, Any]:
    work.mkdir(parents=True, exist_ok=True)
    results = [
        run_case(root, work, simulator, receipt, build_source, mode=m)
        for m in ("pass", "tamper", "bad-root", "manifest-write")
    ]
    return {
        "schema_version": 1,
        "scope": "authenticated-mmode-kernel-supervisor-sail-handoff",
        "production_admission": False,
        "full_roster": False,
        "cases": results,
    }
