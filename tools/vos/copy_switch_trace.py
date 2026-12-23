# SPDX-License-Identifier: Apache-2.0
"""Check [protected copy calls](../../docs/implementation/contracts/boot-roster.md#protected-copy-calls)
at physical loads, retired boundary instructions and individual RAM effects.
"""

from typing import Any

from vos import composition_copy_activation as activation
from vos import (
    copy_activation,
    copy_authority,
    copy_service,
    dialect,
    holdfast_packet_caller,
    image,
    trace,
)
from vos import copy_switch as switch
from vos.composition_copy_activation import _Grant
from vos.copy_activation import CALLS, Controller

type _Write = tuple[int, int, int, int]


def _import(kernel: Controller, label: str) -> int:
    return _Grant(kernel.symbols["_start"][1], len(kernel.text), 29, kernel.symbols[label][1],
                  holdfast_packet_caller._FORWARD).bits()


def _writes(kernel: Controller, client: Controller, frame: _Grant, grants: copy_authority.Grants,
            generation: int, control: str | None) -> list[_Write]:
    """Independent ABI layout. Check every non-service store, including zero bytes and tags."""
    private = kernel.symbols["private"][1]
    base = private + 256
    stack = grants["service_stack"]
    expected: list[_Write] = []

    def put(address: int, value: int, tag: int = 0) -> None:
        expected.append((address, 8, tag, value))

    def zero(address: int, size: int) -> None:
        for offset in range(0, size, 8):
            put(address + offset, 0)

    put(private + 24, stack.bits(), 1)
    put(private + 32, frame.bits(), 1)
    put(private + 40, grants["tohost"].bits(), 1)
    put(private + 8, 1)
    for i, name in enumerate(("ring", "payload", "destination", "signal", "length", "request")):
        put(frame.base + 8 * i, grants[name].bits(), 1)
    for i, name in enumerate(CALLS):
        put(private + 48 + i * 8, grants[name].bits(), 1)
    for i, name in enumerate(("done", "edge_0", "edge_1", "edge_2")):
        put(frame.base + 48 + 8 * i, _import(kernel, name), 1)

    for i, name in enumerate(CALLS):
        if i == 1 and control in ("wrong-source", "depth", "no-link", "stack", "argument"):
            if control == "wrong-source":
                put(private + 8, 2)
            if control == "depth":
                put(private, 1)
            break
        put(base + 48, 1)
        put(base, frame.bits(), 1)
        put(base + 8, switch.client_link(client, f"resume_{i}"), 1)
        for offset, value in ((16, i), (24, 1), (32, 2), (40, 1)):
            put(base + offset, value)
        put(private, 1)
        put(base + 56, stack.bits(), 1)
        put(base + 64, grants[name].bits(), 1)
        args: copy_authority.Registers = {}
        for reg, role in activation._CALLS[name].items():
            args[reg] = (1, grants[role].bits())
        for reg, scalar in ({11: generation}, {11: generation, 12: 7, 13: 0, 15: 1, 16: 1}, {12: 1})[i].items():
            args[reg] = (0, scalar)
        for reg, (tag, word) in sorted(args.items()):
            put(base + 80 + (reg - 10) * 8, word, tag)
        zero(stack.base, stack.size)
        put(private + 8, 2)
        put(base + 48, 2)
        if i == 1 and control in ("phase", "return-edge"):
            put(base + (48 if control == "phase" else 16), 0)
            break
        put(base + 48, 3)
        put(base + 72, 1)
        zero(stack.base, stack.size)
        zero(base, 256)
        put(private + 8, 1)
        put(private, 0)
        put(private + 16, i + 1)
    zero(stack.base, stack.size)
    zero(frame.base, frame.size)
    zero(private, 512)
    put(grants["tohost"].base, 1 if control is None else 2 * switch.FAILURE + 1)
    return expected


def _check_writes(actual: list[_Write], expected: list[_Write]) -> None:
    for index, (seen, wanted) in enumerate(zip(actual, expected, strict=False)):
        if seen != wanted:
            raise ValueError(f"switcher write {index} differs: {seen} != {wanted}")
    if len(actual) != len(expected):
        raise ValueError("incomplete or extra switcher stores")


def observe(loads: image.FixedElfLoads, offsets: dict[str, int], body: bytes, config: copy_service.Config,
            lines: list[str], control: str | None) -> dict[str, Any]:
    code, data, user, service = loads.segments
    kernel, client = switch.programs(loads.entry, offsets, body, config.generation, control)
    if (loads.entry != code.address or code.data != kernel.text or user.data != client.text
            or data.data != kernel.initializer or service.data != copy_activation.padded(body, service.address)
            or [item.address - loads.entry for item in loads.segments] != [
                0, copy_activation.DATA_OFFSET, switch.CLIENT_OFFSET, copy_activation.SERVICE_OFFSET]
            or [item.flags for item in loads.segments] != [5, 6, 5, 5]):
        raise ValueError("protected copy loads differ")
    frame, grants = activation._private_grants(data, service, offsets)
    private = kernel.symbols["private"][1]
    protected = _Grant(private, 512, 9, private)
    handler = _Grant(code.address, len(code.data), 13, kernel.symbols["trap"][1])
    special = [f"S {dialect.SCRS['mtcc']} 1 {handler.bits():016X}",
               f"S {dialect.SCRS['mtdc']} 1 {protected.bits():016X}",
               f"S {dialect.SCRS['mepcc']} 0 0000000000000000",
               f"S {dialect.SCRS['mtdc']} 0 0000000000000000"]
    callee_loads = image.FixedElfLoads(loads.entry, (code, data, service))
    effects = copy_authority._expected(grants, config)
    boundaries = {kernel.symbols[f"{stage}_{i}"][1]: (stage, i)
                  for i in range(3) for stage in ("edge", "call", "return", "restore")}
    for i in range(3):
        boundaries[client.symbols[f"resume_{i}"][1]] = ("resume", i)
    stages: list[tuple[str, int]] = []
    pending: list[list[str]] = []
    calls: list[dict[str, Any]] = []
    writes: list[_Write] = []
    registers: copy_authority.Registers = {}
    expected_stores = _writes(kernel, client, frame, grants, config.generation, control)
    previous = -1
    start = refused = finished = 0
    for group in trace.instruction_groups(trace.iter_commit(lines)):
        _, location, insn = group[0].split()
        pc, word = int(location, 16), int(insn, 16)
        inside = service.address <= pc < service.address + len(service.data)
        if any(line.startswith(("T ", "C ")) or (inside and line.startswith("S ")) for line in group[1:]):
            raise ValueError("trap or unexpected control effect in protected copy")
        if inside:
            pending.append(group)
            continue
        if pending:
            index = len(calls)
            if (index >= len(CALLS) or previous != kernel.symbols[f"call_{index}"][1]
                    or pc != kernel.symbols[f"return_{index}"][1]):
                raise ValueError("unexpected service entry or return")
            name = CALLS[index]
            calls.append(copy_authority._call(callee_loads, grants, name, effects[name], registers, previous,
                                               pending, pc, aborted=False))
            pending.clear()
        if pc == user.address:
            start += 1
            first: copy_authority.Registers = dict.fromkeys(range(1, 32), (0, 0))
            first[2] = (1, frame.bits())
            first[7] = (1, _Grant(user.address, len(user.data), 10, user.address).bits())
            if registers != first or len(special) != 1:
                raise ValueError("unexpected authority at client handover")
        if pc == kernel.symbols["refuse"][1]:
            refused += 1
        if pc == kernel.symbols["finish"][1]:
            finished += 1
        if pc in boundaries:
            stage, index = boundaries[pc]
            stages.append((stage, index))
            link = switch.client_link(client, f"resume_{index}")
            if stage == "edge":
                incoming = (0, 0) if index == 1 and control == "no-link" else (1, link)
                if (previous != client.symbols[f"import_{index}"][1] or registers.get(1) != incoming
                        or registers.get(5) != (1, _import(kernel, f"edge_{index}"))
                        or registers.get(6) != (0, 99 - index) or group[1:] != [f"X 6 0 {index:016X}"]):
                    raise ValueError("switcher import, client link or edge selector differs")
            if stage == "call":
                activation._check_transfer(registers, grants, CALLS[index], config.generation)
                outer = _Grant(code.address, len(code.data), 13, pc + 4, holdfast_packet_caller._BACKWARD)
                if (word != dialect.encode("cjalr", [1, 1, 0], pc) or group[1:] != [f"X 1 1 {outer.bits():016X}"]
                        or writes[-1:] != [(private + 256 + 48, 8, 0, 2)]):
                    raise ValueError("switcher link or running phase differs")
            if stage == "return" and (registers.get(10) != (0, 1) or group[1:] != [f"X 31 1 {protected.bits():016X}"]):
                raise ValueError("service result or switcher frame recovery differs")
            if stage in ("restore", "resume"):
                restored: copy_authority.Registers = dict.fromkeys(range(1, 32), (0, 0))
                restored.update({1: (1, link), 2: (1, frame.bits()), 10: (0, 1)})
                if (registers != restored or writes[-1:] != [(private + 16, 8, 0, index + 1)]
                        or (stage == "resume" and previous != kernel.symbols[f"restore_{index}"][1])):
                    raise ValueError("partial or incorrect client restoration")
        for line in group[1:]:
            event = trace.parse_commit_line(line)
            if event is None:
                raise ValueError("malformed switcher event")
            kind, _, fields, _ = event
            if kind == "X":
                reg, tag, bits = fields
                registers[reg] = (tag, bits)
            elif kind == "S":
                if not special or special.pop(0) != line:
                    raise ValueError("switcher special authority differs")
            elif kind == "W":
                address, width, tag, bits = fields
                if user.address <= pc < user.address + len(user.data):
                    raise ValueError("unexpected client write")
                writes.append((address, width, tag, bits))
            elif (kind == "R" and control in ("phase", "return-edge") and len(calls) == 2
                  and private + 256 <= fields[0] < private + 272):
                raise ValueError("failed return read a saved caller field")
        previous = pc
    expected = [(stage, i) for i in range(3) for stage in ("edge", "call", "return", "restore", "resume")]
    count = 3
    if control is not None:
        count = 2 if control in ("phase", "return-edge") else 1
        expected = expected[:8 if count == 2 else 6]
    if (pending or special or stages != expected or len(calls) != count or start != 1 or finished != 1
            or refused != int(control is not None)):
        raise ValueError(f"incomplete switcher boundary observations: {stages}")
    _check_writes(writes, expected_stores)
    return {"trace_digest": trace.commit_digest(lines).short_digest(), "control": control,
            "switcher_stores": len(writes), "client_returns": sum(stage == "resume" for stage, _ in stages),
            "calls": calls, "client_stack": frame.describe(), "protected_state": protected.describe()}
