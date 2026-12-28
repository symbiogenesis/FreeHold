# SPDX-License-Identifier: Apache-2.0
"""Exercise [the composed IO window](../../docs/hardware/platform-device-contracts.md#unclaimed-io-and-the-attested-device-tree)."""

import subprocess
from pathlib import Path

from vos import asm, block_persistence, config, socmap


def probe(root: Path, first: int, end: int, tree: bytes) -> str:
    """Compare every ROM word with a separately loaded copy and require precise faults."""
    path = root / socmap.COMPOSITION
    uart = config.integer(path, "platform", "uart", "base")
    size = config.integer(path, "platform", "uart", "size")
    if uart is None or size is None or size % 8 or size < 32:
        raise ValueError("expected a complete aligned UART aperture")
    if (first % 8 or end % 8 or not 0 < len(tree) <= end - first <= 65536
            or not tree.startswith(bytes.fromhex("d00dfeed"))):
        raise ValueError("invalid DTB or reservation")
    mirror = tree.ljust(end - first, b"\0")
    words = "\n".join(f".dword 0x{int.from_bytes(mirror[i:i + 8], 'little'):016x}"
                      for i in range(0, len(mirror), 8))
    # Independent expectations at the character interface. The guest never
    # sees the loader input through the checker until it performs each load.
    return f"""
        .text
        .globl _start
_start:
        cmove c8, c1
        la c9, handler
        cspecialrw cnull, mtcc, c9
        li t5, 0
        li gp, 1
        li t0, {first}
        csetaddr c10, c8, t0
        li t0, mirror
        csetaddr c11, c8, t0
        li t3, {len(mirror) // 8}
scan:
        ld t0, 0(c10)
        ld t1, 0(c11)
        bne t0, t1, fail
        lc c12, 0(c10)
        cgettag t0, c12
        bnez t0, fail
        cincoffsetimm c10, c10, 8
        cincoffsetimm c11, c11, 8
        addi t3, t3, -1
        bnez t3, scan
        li gp, 2
        li t6, {first}
        csetaddr c10, c8, t6
        li t5, 7
        sd zero, 0(c10)
        bnez t5, fail
        li gp, 3
        li t6, {uart + size}
        csetaddr c10, c8, t6
        li t5, 5
        ld t0, 0(c10)
        bnez t5, fail
        li t5, 7
        sd zero, 0(c10)
        bnez t5, fail
        li gp, 4
        li t0, {uart}
        csetaddr c10, c8, t0
        lw t1, 20(c10)
        li t2, 60
        bne t1, t2, fail
        li t6, {uart + 24}
        li t5, 5
        lw t1, 24(c10)
        bnez t5, fail
        li t0, 0x141
        sw t0, 28(c10)
poll:
        lw t1, 20(c10)
        andi t3, t1, 1
        bnez t3, poll
        bne t1, t2, fail
        li gp, 0
        j exit
handler:
        beqz t5, fail
        csrr t4, mcause
        bne t4, t5, fail
        csrr t4, mtval
        bne t4, t6, fail
        li t5, 0
        csrr t4, mepc
        addi t4, t4, 4
        csrw mepc, t4
        mret
fail:
        beqz gp, halt
exit:
        slli t0, gp, 1
        ori t0, t0, 1
        li t1, tohost
        csetaddr c31, c8, t1
        sd t0, 0(c31)
halt:
        j halt
        .data
        .align 3
tohost:
        .dword 0
mirror:
{words}
"""


def device_tree(root: Path, sim: Path, work: Path) -> bytes:
    """Compile the configured emulator's device tree, rejecting compiler diagnostics."""
    command = [str(sim), "--config", str(root / socmap.COMPOSITION)]
    dts = subprocess.run([*command, "--print-device-tree"], cwd=work, capture_output=True,
                         check=True, timeout=60)
    built = subprocess.run(["dtc", "-I", "dts", "-O", "dtb"], input=dts.stdout,
                           cwd=work, capture_output=True, check=True, timeout=60)
    if built.stderr:
        raise ValueError(f"dtc diagnostic: {built.stderr!r}")
    return built.stdout


def run_sail(root: Path, sim: Path, work: Path, first: int, end: int) -> Path:
    """Generate and load a real blob, then require a final-word mismatch to fail the same ELF."""
    command = [str(sim), "--config", str(root / socmap.COMPOSITION)]
    tree = device_tree(root, sim, work)
    source = work / "probe.s"
    source.write_text(probe(root, first, end, tree), encoding="utf-8")
    elf = work / "probe.elf"
    asm.assemble_file(source, elf)
    blob = work / "tree.dtb"
    blob.write_bytes(tree)
    changed = work / "changed.dtb"
    changed.write_bytes(tree[:-1] + bytes([tree[-1] ^ 1]))
    for image, expected, output in ((blob, None, b"A"), (changed, 1, b"")):
        terminal = image.with_suffix(".terminal")
        ran = subprocess.run([*command, "--device-tree-blob", str(image), "--terminal-log", str(terminal),
                              "--inst-limit", "150000", str(elf)], cwd=work, capture_output=True, text=True,
                             timeout=120, check=False)
        log = ran.stdout + ran.stderr
        if (not block_persistence.htif_verdict(log, ran.returncode, expected)
                or terminal.read_bytes() != output):
            raise ValueError(f"{image.name}: unexpected Sail exit or terminal bytes: {log[-800:]}")
    if blob.read_bytes() != tree:
        raise ValueError("DTB changed during replay")
    print(f"ok Sail: {len(tree)} DTB bytes, {end - first - len(tree)} padding bytes, "
          "changed blob detected, ROM and IO faults, UART byte A")
    return blob
