# SPDX-License-Identifier: Apache-2.0
"""Emit the [protected copy fixture](../../docs/implementation/contracts/boot-roster.md#protected-copy-calls).

The [scalar ABI](../../docs/implementation/contracts/purecap-abi.md#4-calls-and-returns)
owns the activation offsets. The first half of the private area contains the
context header, client and device grants, and the fixed per-edge export slots.
The second half is the one activation frame.
"""

from typing import Final

from vos import asm, copy_activation, copy_target, holdfast_packet_caller
from vos.composition_copy_activation import _Grant
from vos.copy_activation import (
    CALLS,
    DATA_OFFSET,
    FRAME_BYTES,
    SERVICE_OFFSET,
    STACK_BYTES,
    Controller,
)

CLIENT_OFFSET: Final = 0x300000
PRIVATE_BYTES: Final = 512
FRAME: Final = 256
FAILURE: Final = 91
CONTROLS: Final = ("wrong-source", "depth", "no-link", "stack", "argument", "phase", "return-edge")
# None denotes a scalar argument. Other entries are offsets on the client's stack.
ARGUMENTS: Final = ((0, None), (0, None, None, None, 8, None, None, 24), (0, 16, None, 32, 40))


def _assemble(lines: list[str], base: int) -> Controller:
    source = "\n".join(lines) + "\n"
    sections, symbols, entry = asm.Assembler(
        source, "protected copy", text_base=base, data_base=base + DATA_OFFSET).assemble()
    text, data = sections
    if entry != base or not 0 < len(text.data) < 4096:
        raise ValueError("unexpected protected copy code extent")
    return Controller(source, copy_activation.padded(bytes(text.data), base), bytes(data.data), symbols)


def _client(base: int, generation: int, control: str | None) -> Controller:
    """The client can reach kernel text only by invoking its sealed imports."""
    scalar = ({11: generation}, {11: generation, 12: 7, 13: 0, 15: 1, 16: 1}, {12: 1})
    lines = [".text", "_start:"]
    for index, signature in enumerate(ARGUMENTS):
        for reg, slot in enumerate(signature, 10):
            lines.append(f"li x{reg}, {scalar[index][reg]}" if slot is None else f"lc c{reg}, {slot}(c2)")
        # An arbitrary incoming selector must not determine the chosen edge.
        lines += [f"li x6, {99 - index}", f"lc c5, {56 + index * 8}(c2)", "cmove c1, cnull"]
        if index == 1:
            if control == "stack":
                lines.append("cincoffsetimm c2, c2, 8")
            if control == "argument":
                lines.append("cmove c14, cnull")
        call = "cjr c5" if index == 1 and control == "no-link" else "cjalr c1, c5, 0"
        lines += [f"import_{index}:", call, f"resume_{index}:", "li x5, 1", "bne x10, x5, failed"]
    for slot, op, expected in ((16, "lbu", 123), (32, "ld", 1), (40, "lwu", 7)):
        lines += [f"lc c7, {slot}(c2)", f"{op} x5, 0(c7)", f"li x6, {expected}", "bne x5, x6, failed"]
    lines += ["li x10, 0", "j report", "failed:", "li x10, 1", "report:", "lc c5, 48(c2)",
              "cjalr c1, c5, 0", "stop:", "ebreak"]
    return _assemble(lines, base)


def _bootstrap(client: Controller, offsets: dict[str, int], service_bytes: int, kernel_bytes: int,
               service_prefix: int) -> list[str]:
    client_base = client.symbols["_start"][1]
    service = client_base - CLIENT_OFFSET + SERVICE_OFFSET - service_prefix
    lines = [f".equ client, {client_base:#x}", f".equ service, {service:#x}",
             ".text", "_start:", "cmove c4, c1"]

    def grant(reg: int, name: str, size: int, mask: int) -> None:
        lines.extend([f"la c5, {name}", "cgetaddr x5, c5", f"csetaddr c{reg}, c4, x5",
                      f"li x5, {size}", f"csetbounds c{reg}, c{reg}, x5",
                      f"li x5, {mask}", f"candperm c{reg}, c{reg}, x5"])

    def code(name: str, size: int, target: str, mask: int) -> None:
        lines.extend([f"la c7, {name}", f"li x5, {size}", "csetbounds c7, c7, x5",
                      f"la c5, {target}", "cgetaddr x5, c5", "csetaddr c7, c7, x5",
                      f"li x5, {mask}", "candperm c7, c7, x5"])

    grant(31, "private", PRIVATE_BYTES, 0xfe)
    grant(2, "client_stack", FRAME_BYTES, 0xfe)
    grant(7, "service_stack", STACK_BYTES, 0xfe)
    lines += ["sc c7, 24(c31)", "sc c2, 32(c31)"]
    grant(7, "tohost", 8, 6)
    lines += ["sc c7, 40(c31)", "li x5, 1", "sd x5, 8(c31)"]
    for i, (name, size) in enumerate((("ring", copy_target.RING_BYTES), ("payload", 1), ("destination", 1),
                                      ("signal", 4), ("length", 8), ("request", 4))):
        grant(7, name, size, 2 if name == "payload" else 6)
        lines.append(f"sc c7, {i * 8}(c2)")
    for i, entry in enumerate(CALLS):
        lines.append(f".equ {entry}, {service + offsets[entry]:#x}")
        code("service", service_bytes, entry, 0x102)
        lines += ["csealentry c7, c7", f"sc c7, {48 + i * 8}(c31)"]
    for i, target in enumerate(("done", "edge_0", "edge_1", "edge_2")):
        code("_start", kernel_bytes, target, 0x9cb)
        lines += ["csealentry c7, c7", f"sc c7, {48 + i * 8}(c2)"]
    code("_start", kernel_bytes, "trap", 0x9ca)
    lines += ["cspecialrw cnull, mtcc, c7", "cspecialrw cnull, mtdc, c31",
              "cmove c5, cnull", "cspecialrw cnull, mepcc, c5"]
    code("client", len(client.text), "client", 0x102)
    return [*lines, "cclear 0, 0xff7b", "cclear 1, 0xffff", "cjr c7"]


def _scrub(label: str, reg: int, size: int) -> list[str]:
    return [f"li x5, {size // 8}", f"{label}:", f"sc cnull, 0(c{reg})",
            f"cincoffsetimm c{reg}, c{reg}, 8", "addi x5, x5, -1", f"bnez x5, {label}"]


def _check(slot: int, value: int) -> list[str]:
    return [f"ld x7, {slot}(c31)", f"li x5, {value}", "bne x7, x5, refuse"]


def client_link(client: Controller, label: str) -> int:
    return _Grant(client.symbols["_start"][1], len(client.text), 10, client.symbols[label][1],
                  holdfast_packet_caller._BACKWARD).bits()


def _caller(client: Controller, label: str, edge: int) -> list[str]:
    return [*_check(0, 0), *_check(8, 1), *_check(16, edge), *_check(FRAME + 48, 0),
            "lc c7, 32(c31)", "bne x2, x7, refuse", "cgettag x7, c2", "beqz x7, refuse",
            f"li x7, {client_link(client, label)}", "bne x1, x7, refuse",
            "cgettag x7, c1", "beqz x7, refuse"]


def _edge(client: Controller, i: int, control: str | None) -> list[str]:
    signature = ARGUMENTS[i]
    lines = [f"edge_{i}:", f"li x6, {i}", "cspecialrw c31, mtdc, cnull"]
    if i == 1 and control in ("wrong-source", "depth"):
        lines += ["li x5, 2" if control == "wrong-source" else "li x5, 1",
                  "sd x5, 8(c31)" if control == "wrong-source" else "sd x5, 0(c31)"]
    lines += _caller(client, f"resume_{i}", i)
    for reg, slot in enumerate(signature, 10):
        lines += [f"cgettag x7, c{reg}", ("bnez" if slot is None else "beqz") + " x7, refuse"]
    lines += [f"cincoffsetimm c30, c31, {FRAME}", "li x5, 1", "sd x5, 48(c30)",
              "sc c2, 0(c30)", "sc c1, 8(c30)", "sd x6, 16(c30)", "sd x5, 24(c30)",
              "li x7, 2", "sd x7, 32(c30)", "sd x5, 40(c30)", "sd x5, 0(c31)",
              "lc c2, 24(c31)", "sc c2, 56(c30)", f"lc c1, {48 + i * 8}(c31)", "sc c1, 64(c30)"]
    for arg, slot in enumerate(signature):
        op = "sd x" if slot is None else "sc c"
        lines.append(f"{op}{10 + arg}, {80 + arg * 8}(c30)")
    lines += _scrub(f"prepare_{i}", 2, STACK_BYTES)
    lines += [f"la c7, local_{i}", "li x5, 0xffe", "candperm c7, c7, x5", "cjr c7",
              f"local_{i}:", "li x7, 2", "sd x7, 8(c31)", "sd x7, 48(c30)", "lc c1, 64(c30)"]
    for arg, slot in enumerate(signature):
        op = "ld x" if slot is None else "lc c"
        lines.append(f"{op}{10 + arg}, {80 + arg * 8}(c30)")
    keep = 6 | (((1 << len(signature)) - 1) << 10)
    lines += [f"cclear {half}, {(~keep >> (16 * half)) & 0xffff:#x}" for half in range(2)]
    lines += [f"call_{i}:", "cjalr c1, c1, 0", f"return_{i}:", "cspecialrw c31, mtdc, cnull"]
    if i == 1 and control in ("phase", "return-edge"):
        lines.append(f"sd x0, {FRAME + (48 if control == 'phase' else 16)}(c31)")
    for slot, expected in ((0, 1), (8, 2), (16, i), (FRAME + 48, 2), (FRAME + 16, i),
                           (FRAME + 24, 1), (FRAME + 32, 2), (FRAME + 40, 1)):
        lines += _check(slot, expected)
    lines += ["cgettag x7, c10", "bnez x7, refuse", f"cincoffsetimm c30, c31, {FRAME}",
              "li x7, 3", "sd x7, 48(c30)", "sd x10, 72(c30)", "lc c2, 24(c31)",
              *_scrub(f"cleanup_{i}", 2, STACK_BYTES),
              "lc c2, 0(c30)", "lc c1, 8(c30)", "ld x10, 72(c30)", *_scrub(f"pop_{i}", 30, FRAME),
              "li x5, 1", "sd x5, 8(c31)", "sd x0, 0(c31)", f"li x5, {i + 1}", "sd x5, 16(c31)",
              "cclear 0, 0xfbf9", "cclear 1, 0xffff", f"restore_{i}:", "ret"]
    return lines


def programs(base: int, offsets: dict[str, int], body: bytes, generation: int,
             control: str | None, *, service_prefix: int = 0) -> tuple[Controller, Controller]:
    if control is not None and control not in CONTROLS:
        raise ValueError("unknown switcher control")
    client = _client(base + CLIENT_OFFSET, generation, control)
    if not 0 <= service_prefix < len(body) or service_prefix % 4:
        raise ValueError("invalid protected copy entry prefix")
    service = copy_activation.padded(body, base + SERVICE_OFFSET - service_prefix)
    if any(offsets[name] % 4 or not 0 <= offsets[name] < len(body) for name in CALLS):
        raise ValueError("invalid copy export offset")
    size = 4096
    for _ in range(4):
        lines = _bootstrap(client, offsets, len(service), size, service_prefix)
        for i in range(len(CALLS)):
            lines += _edge(client, i, control)
        lines += ["done:", "cspecialrw c31, mtdc, cnull", *_caller(client, "stop", len(CALLS)),
                  "bnez x10, refuse", "j finish", "trap:", "li x10, 111", "j finish",
                  "refuse:", f"li x10, {FAILURE}", "finish:", "cspecialrw c31, mtdc, cnull",
                  "lc c7, 40(c31)", "lc c2, 24(c31)", *_scrub("discard", 2, STACK_BYTES),
                  "lc c2, 32(c31)", *_scrub("clear_client", 2, FRAME_BYTES),
                  "cmove c5, cnull", "cspecialrw cnull, mtdc, c5", *_scrub("erase", 31, PRIVATE_BYTES),
                  "cclear 0, 0xfb7f", "cclear 1, 0xffff", "slli x10, x10, 1", "ori x10, x10, 1",
                  "sd x10, 0(c7)", "halt:", "j halt", ".data", "ring:", f".space {copy_target.RING_BYTES}",
                  "service_stack:", f".space {STACK_BYTES}", "client_stack:", f".space {FRAME_BYTES}",
                  "payload:", ".dword 123"]
        for name in ("destination", "signal", "length", "request", "tohost"):
            lines += [f"{name}:", ".dword 0"]
        lines += [".balign 64", "private:", f".space {PRIVATE_BYTES}"]
        kernel = _assemble(lines, base)
        if len(kernel.text) == size:
            return kernel, client
        size = len(kernel.text)
    raise ValueError("unstable protected copy kernel extent")
