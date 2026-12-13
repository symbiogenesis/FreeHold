# SPDX-License-Identifier: Apache-2.0
"""Build a bounded [copy handoff](../../docs/implementation/contracts/boot-roster.md#executable-bounds-in-the-standalone-copy-handoff).

The controller models one trusted caller at depth one. The measured kernel
still owns descriptor, context and phase checks in the
[switcher protocol](../../docs/implementation/contracts/purecap-abi.md#4-calls-and-returns).
"""

from dataclasses import dataclass
from typing import Final

from vos import asm, copy_envelope, copy_target, dialect, memplan

DATA_OFFSET: Final = 0x200000
SERVICE_OFFSET: Final = 0x400000
STACK_BYTES: Final = 4096
FRAME_BYTES: Final = 128
CALLS: Final = ("vos_copy_init_generation", "vos_copy_submit", "vos_copy_take")


@dataclass(frozen=True)
class Controller:
    source: str
    text: bytes
    initializer: bytes
    symbols: dict[str, tuple[str, int]]


def padded(text: bytes, base: int) -> bytes:
    """Fill exact executable bounds with breakpoint instructions."""
    if not text or len(text) % 4:
        raise ValueError("copy activation requires complete instructions")
    while len(text) % memplan.representable_granule(len(text)):
        text += bytes.fromhex("73001000")
    if base % memplan.representable_granule(len(text)):
        raise ValueError("misaligned copy activation text")
    return text


def _source(base: int, offsets: dict[str, int], service_bytes: int, caller_bytes: int,
            generation: int, archived: bool) -> str:
    service = base + SERVICE_OFFSET
    lines = [f".equ service_code, {service:#x}", ".text", ".globl _start", "_start:", "    cmove c4, c1"]

    def grant(reg: int, label: str, size: int, permissions: int) -> None:
        lines.extend([f"    la c5, {label}", "    cgetaddr x5, c5", f"    csetaddr c{reg}, c4, x5",
                      f"    li x5, {size}", f"    csetbounds c{reg}, c{reg}, x5",
                      f"    li x5, {permissions}", f"    candperm c{reg}, c{reg}, x5"])

    def code(label: str, entry: str, size: int, permissions: int) -> None:
        lines.extend([f"    la c7, {label}", f"    li x5, {size}", "    csetbounds c7, c7, x5",
                      f"    la c5, {entry}", "    cgetaddr x5, c5", "    csetaddr c7, c7, x5",
                      f"    li x5, {permissions}", "    candperm c7, c7, x5"])

    grant(31, "private_frame", FRAME_BYTES, 0xFE)
    for index, (label, size, mask) in enumerate((
            ("ring", copy_target.RING_BYTES, 6), ("payload", 1, 2), ("destination", 1, 6),
            ("signal", 4, 6), ("length", 8, 6), ("request", 4, 6), ("tohost", 8, 6))):
        grant(7, label, size, mask)
        lines.append(f"    sc c7, {index * 8}(c31)")
    for index, name in enumerate(CALLS):
        lines.append(f".equ {name}, {service + offsets[name]:#x}")
        code("service_code", name, service_bytes, 0x102)
        lines += ["    csealentry c7, c7", f"    sc c7, {56 + index * 8}(c31)"]
    grant(7, "service_stack", STACK_BYTES, 0xFE)
    lines += ["    sc c7, 80(c31)", "    cspecialrw cnull, mtdc, c31",
              "    cmove c5, cnull", "    cspecialrw cnull, mepcc, c5"]
    code("_start", "trap", caller_bytes, 0x9CA)
    lines.append("    cspecialrw cnull, mtcc, c7")
    code("_start", "activation", caller_bytes, 0x9CA)
    lines += ["    cclear 0, 0xff7f", "    cclear 1, 0xffff", "    cjr c7",
              "activation:", "    cspecialrw c31, mtdc, cnull"]

    def scrub(label: str) -> None:
        # Reload the base from private state, regardless of the incoming csp.
        lines.extend(["    lc c2, 80(c31)", f"    li x5, {STACK_BYTES // 8}", f"{label}:",
                      "    sc cnull, 0(c2)", "    cincoffsetimm c2, c2, 8",
                      "    addi x5, x5, -1", f"    bnez x5, {label}"])

    for index, args in enumerate((
            ("lc c10, 0(c31)", f"li x11, {generation}"),
            ("lc c10, 0(c31)", f"li x11, {generation}", "li x12, 7", "li x13, 0",
             "lc c14, 8(c31)", "li x15, 1", "li x16, 1", "lc c17, 24(c31)"),
            ("lc c10, 0(c31)", "lc c11, 16(c31)", "li x12, 1", "lc c13, 32(c31)", "lc c14, 40(c31)"))):
        scrub(f"prepare_{index}")
        lines.extend(f"    {arg}" for arg in args)
        lines.append(f"    lc c1, {56 + index * 8}(c31)")
        keep = (1 << 1) | (1 << 2) | (((1 << len(args)) - 1) << 10)
        for half in range(2):
            lines.append(f"    cclear {half}, {(~keep >> (16 * half)) & 0xffff:#x}")
        lines += [f"call_{index}:", "    cjalr c1, c1, 0",
                  "    cspecialrw c31, mtdc, cnull", "    cclear 0, 0xfbff", "    cclear 1, 0x7fff"]
        scrub(f"cleanup_{index}")
        lines += ["    li x5, 1", "    bne x10, x5, failed"]
    lines += ["    lc c7, 16(c31)", "    lbu x5, 0(c7)", "    li x6, 123", "    bne x5, x6, failed",
              "    lc c7, 32(c31)", "    ld x5, 0(c7)", "    li x6, 1", "    bne x5, x6, failed",
              "    lc c7, 40(c31)", "    lwu x5, 0(c7)", "    li x6, 7", "    bne x5, x6, failed",
              "    li x5, 0", "    j finish", "failed:", "    li x5, 1", "    j finish",
              "trap:"]
    if archived:
        # Reproduce the [original successful handoff](../composer/README.md#private-frame-activation).
        lines.append("    cspecialrw c31, mtdc, cnull")
    else:
        lines += ["    cclear 0, 0xffff", "    cclear 1, 0xffff", "    cspecialrw c31, mtdc, cnull",
                  "    cspecialrw cnull, mepcc, c5"]
        scrub("abort_cleanup")
    lines += ["    csrr x5, mcause", "    ori x5, x5, 128", "finish:", "    lc c7, 48(c31)"]
    if not archived:
        # Keep only the terminal status, HTIF grant and frame until the last store to the frame.
        lines += ["    cclear 0, 0xff5f", "    cclear 1, 0x7fff", "    cspecialrw cnull, mtdc, c6"]
        lines.extend(f"    sc cnull, {offset}(c31)" for offset in range(0, FRAME_BYTES, 8))
        lines.append("    cmove c31, cnull")
    lines += ["    slli x5, x5, 1", "    ori x5, x5, 1", "    sd x5, 0(c7)",
              "halt:", "    j halt", ".data", "ring:", f"    .space {copy_target.RING_BYTES}",
              "service_stack:", f"    .space {STACK_BYTES}", "private_frame:", f"    .space {FRAME_BYTES}",
              "payload:", "    .dword 123"]
    for name in ("destination", "signal", "length", "request", "tohost"):
        lines.extend([f"{name}:", "    .dword 0"])
    return "\n".join([*lines, ""])


def controller(base: int, offsets: dict[str, int], service: bytes, generation: int, *,
               archived: bool = False) -> Controller:
    """Resolve the caller's own executable bounds after instruction expansion."""
    text = padded(service, base + SERVICE_OFFSET)
    if (set(offsets) != set(copy_envelope.PUBLIC_ENTRIES) or len(set(offsets.values())) != len(offsets)
            or any(offset % 4 or not 0 <= offset < len(service) for offset in offsets.values())
            or not 0 < generation < 2**32):
        raise ValueError("invalid copy activation entries or generation")
    size = 4096
    for _ in range(4):
        source = _source(base, offsets, len(text), size, generation, archived)
        sections, symbols, entry = asm.Assembler(
            source, "copy activation", text_base=base, data_base=base + DATA_OFFSET).assemble()
        code, data = sections
        body = padded(bytes(code.data), base)
        if entry != base or len(body) > DATA_OFFSET or DATA_OFFSET + len(data.data) > SERVICE_OFFSET:
            raise ValueError("invalid copy activation placement")
        if len(body) == size:
            return Controller(source, body, bytes(data.data), symbols)
        size = len(body)
    raise ValueError("unstable copy activation executable extent")


def fault_control(body: bytes, offsets: dict[str, int], entry: str) -> bytes:
    """Spill the sealed return, destroy the stack pointer and attempt a privileged read."""
    if entry not in CALLS:
        raise ValueError("unknown copy activation fault entry")
    start = offsets[entry]
    words = (("sc", [1, -8, 2]), ("cmove", [2, 0]), ("cspecialrw", [5, dialect.SCRS["mtdc"], 0]))
    probe = b"".join(dialect.encode(op, args, start + 4 * i).to_bytes(4, "little")
                     for i, (op, args) in enumerate(words))
    end = start + len(probe)
    if (start < 0 or end > len(body) or start % 4
            or any(start < other < end for other in offsets.values())):
        raise ValueError("copy activation fault control crosses an entry or code boundary")
    return body[:start] + probe + body[end:]
