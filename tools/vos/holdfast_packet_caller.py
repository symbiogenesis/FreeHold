# SPDX-License-Identifier: Apache-2.0
"""Observe the protected development caller, guard and caller-visible refusal effects."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from vos import composition_packet, dialect, trace

_ADDRESS_LIMIT = 1 << 36
# The shared development PCC has global privileged root permissions. The
# [register encoding](../../model/model/core/reg_type.sail#regval_from_reg)
# applies [null XOR](../../model/model/core/cap_common.sail#capToMemBits)
# to the packed object type, so forward and backward sentries read as 1 and 2.
_DEVELOPMENT_PCC = 0b11101 << 59
_FORWARD = 1 << 55
_BACKWARD = 2 << 55
_STACK = 0b01001


def _data_capability(base: int, size: int, permissions: int) -> int:
    """Pack only exactly representable unsealed fixture objects at their base.

    [Exact bounds](../../model/model/core/cap_common.sail#setCapBounds)
    and [field positions](../../model/model/core/cap_format.sail#encCapToBits).
    """
    top = base + size
    exponent = max(0, size.bit_length() - 7)
    if not 0 <= base < top <= _ADDRESS_LIMIT or (base | top) % (1 << exponent):
        raise ValueError("packet caller requires exact, nonwrapping capability bounds")
    encoded = exponent + 1 if size >= 64 else 0
    return ((permissions << 59) | ((encoded ^ 31) << 50) | (((base >> exponent) & 255) << 42)
            | (((top >> exponent) & 63) << 36) | base)


@dataclass(frozen=True)
class _Step:
    pc: int
    word: int
    effects: list[str]

    def check(self, pc: int, mnemonic: str, operands: list[int], write: str | list[str] | None, label: str) -> None:
        expected = [] if write is None else [write] if isinstance(write, str) else write
        if self.pc != pc or self.word != dialect.encode(mnemonic, operands, pc) or self.effects != expected:
            raise ValueError(f"{label} at {pc:#x} ({mnemonic})")


def _write(register: int, value: int, *, tagged: bool = False) -> str:
    return f"X {register} {int(tagged)} {value:016X}"


def _guard(steps: list[_Step], guard: int, bound: int, refusal: int, raw: int,
           getters: dict[int, dict[str, int]], truncated: bool) -> int:
    """Check the IDL guard word and sole allowed effect at each retired PC."""
    program = composition_packet.guard_program(guard, bound, refusal, raw)
    registers = {0: 0}
    pc = guard
    for index, step in enumerate(steps):
        mnemonic, operands = program[(pc - guard) // 4]
        dest, src = operands[:2]
        write = None
        target = pc + 4
        if mnemonic in {"beq", "bne", "bltu"}:
            left, right = registers[dest], registers[src]
            if {"beq": left == right, "bne": left != right, "bltu": left < right}[mnemonic]:
                target = operands[2]
        elif mnemonic.startswith("cget"):
            registers[dest] = getters[src][mnemonic]
            write = _write(dest, registers[dest])
        elif mnemonic in {"addi", "addiw", "andi"}:
            value = registers[src]
            registers[dest] = (value & operands[2]) if mnemonic == "andi" else value + operands[2]
            write = _write(dest, registers[dest])
        elif mnemonic not in {"cjal", "cjalr"}:
            raise ValueError(f"unsupported packet guard instruction {mnemonic}")
        step.check(pc, mnemonic, operands, write, "packet guard word or effect differs")
        if mnemonic in {"cjal", "cjalr"}:
            if (mnemonic == "cjalr") != truncated:
                raise ValueError("unexpected packet guard exit")
            return index + 1
        if (target == refusal) != (truncated and pc == bound):
            raise ValueError("unexpected packet guard branch decision")
        pc = target
    raise ValueError("incomplete packet guard")


def _check_spill(step: _Step, sp: int, top: int, frame: int, slots: dict[int, int],
                 arguments: Mapping[int, int]) -> None:
    """Require a tagged, frame-local save before each reload, even for reused slots."""
    for mnemonic in ("sc", "lc"):
        row = dialect.TABLE[mnemonic]
        if not composition_packet._row_matches_word(step.word, row):
            continue
        reg, offset, base = (composition_packet._decode_slot(step.word, slot) for slot in row.slots)
        if base != 2:
            break
        address = sp + offset
        if offset % 8 or not sp + 16 <= address <= top - 8:
            raise ValueError("packet spill outside live local slots")
        label = "packet argument spill differs"
        if mnemonic == "sc":
            if reg not in arguments:
                raise ValueError("unexpected packet spill source")
            slots[address] = arguments[reg]
            step.check(step.pc, mnemonic, [reg, offset, base], f"W {address:016X} 8 1 {slots[address]:016X}", label)
        else:
            if address not in slots or reg < 3:
                raise ValueError("uninitialized packet spill or invalid destination")
            value = slots[address]
            step.check(step.pc, mnemonic, [reg, offset, base],
                       [f"R {address:016X} 8 1 {value:016X}", _write(reg, value, tagged=True)], label)
        return
    for effect in step.effects:
        parts = effect.split()
        if parts[0] == "X" and parts[1] in {"1", "2"}:
            raise ValueError("packet changed link or stack outside a call or return")
        if parts[0] in {"R", "W"} and int(parts[1], 16) < frame:
            raise ValueError("packet accessed its stack outside a checked spill")


def _observe_stack(steps: list[_Step], resume: int, base: int, frame_cap: int,
                   arguments: Mapping[int, int]) -> dict[str, int]:
    """Follow nested sentries, frame saves and the two refusal paths' argument spills."""
    frame = frame_cap % _ADDRESS_LIMIT
    sp = frame
    peak = calls = 0
    entering: int | None = resume
    frames: list[tuple[int, int, dict[int, int]]] = []
    index = 0
    while index < len(steps) and steps[index].pc != resume:
        step = steps[index]
        pc = step.pc
        if entering is not None:
            if index + 4 >= len(steps):
                raise ValueError("incomplete packet frame save")
            size = -composition_packet._decode_slot(steps[index + 1].word, dialect.TABLE["cincoffsetimm"].slots[2])
            if size <= 0 or size % 16 or sp - size < base:
                raise ValueError("packet frame exceeds available stack or is misaligned")
            parent = frame_cap - frame + sp
            link = _DEVELOPMENT_PCC | _BACKWARD | entering
            frames.append((sp, link, {}))
            sp -= size
            label = "packet stack or link save differs"
            step.check(pc, "cmove", [30, 2], _write(30, parent, tagged=True), label)
            steps[index + 1].check(pc + 4, "cincoffsetimm", [2, 2, -size], _write(2, parent - size, tagged=True), label)
            steps[index + 2].check(pc + 8, "sc", [30, 0, 2], f"W {sp:016X} 8 1 {parent:016X}", label)
            steps[index + 3].check(pc + 12, "sc", [1, 8, 2], f"W {sp + 8:016X} 8 1 {link:016X}", label)
            peak = max(peak, frame - sp)
            calls += 1
            entering = None
            index += 4
            continue
        if not frames:
            raise ValueError("packet instruction outside a live frame")
        top, link, slots = frames[-1]
        if step.word == dialect.encode("lc", [1, 8, 2], pc):
            if index + 3 >= len(steps) or steps[index + 3].pc != link % _ADDRESS_LIMIT:
                raise ValueError("packet return did not resume at the saved link")
            parent = frame_cap - frame + top
            label = "packet stack or link restore differs"
            step.check(pc, "lc", [1, 8, 2], [f"R {sp + 8:016X} 8 1 {link:016X}", _write(1, link, tagged=True)], label)
            steps[index + 1].check(pc + 4, "lc", [2, 0, 2],
                                   [f"R {sp:016X} 8 1 {parent:016X}", _write(2, parent, tagged=True)], label)
            steps[index + 2].check(pc + 8, "cjalr", [0, 1, 0], None, label)
            sp = top
            frames.pop()
            index += 3
            continue
        if composition_packet._row_matches_word(step.word, dialect.TABLE["cjal"]):
            row = dialect.TABLE["cjal"]
            target = pc + composition_packet._decode_slot(step.word, row.slots[1])
            if index + 1 >= len(steps) or steps[index + 1].pc != target:
                raise ValueError("packet jump target differs")
            if composition_packet._decode_slot(step.word, row.slots[0]):
                entering = pc + 4
                sentry = _DEVELOPMENT_PCC | _BACKWARD | entering
                step.check(pc, "cjal", [1, target], _write(1, sentry, tagged=True), "packet call link differs")
            else:
                step.check(pc, "cjal", [0, target], None, "packet jump effects differ")
        elif composition_packet._row_matches_word(step.word, dialect.TABLE["cjalr"]):
            raise ValueError("packet bypassed the saved return sequence")
        else:
            _check_spill(step, sp, top, frame, slots, arguments)
        index += 1
    if frames or index == len(steps) or (calls and entering is not None):
        raise ValueError("incomplete packet frame traversal")
    return {"available_bytes": frame - base, "peak_bytes": peak, "calls": calls}


def _return_effects(steps: list[_Step], *, resume: int, guard: int, refusal: int, truncated: bool,
                    stack_base: int, frame_cap: int, objects_end: int, layout: dict[str, Any],
                    bases: dict[str, int], descriptors: dict[str, dict[str, int]]) -> dict[str, int]:
    """Check the two FramingShort executions and the guard's direct refusal."""
    frame = frame_cap % _ADDRESS_LIMIT
    link = _DEVELOPMENT_PCC | _BACKWARD | resume
    fields = layout["descriptor_fields"]
    metadata: dict[tuple[int, int], int] = {}
    lengths: set[tuple[int, int]] = set()
    stores: dict[tuple[int, int], int] = {}
    status: dict[tuple[int, int], int] = {}
    if not truncated:
        for role, descriptor in descriptors.items():
            for name, field in fields.items():
                key = bases[role] + field["offset"], field["bytes"]
                metadata[key] = descriptor[name]
                if name == "length":
                    lengths.add(key)
        result = bases["result"]
        for name, field in layout["result_fields"].items():
            key = result + field["offset"], field["bytes"]
            stores[key] = {"ok_flag": 0, "error_code": 1, "copied_bytes": 0}[name]
            if name != "copied_bytes":
                status[key] = stores[key]
        view = result + layout["returned_view_descriptor_offset"]
        destination = descriptors["destination_descriptor"]
        for name, field in fields.items():
            stores[view + field["offset"], field["bytes"]] = (
                destination[name] if name in {"cursor", "logical_base", "length"} else 0)

    returned = False
    reads = 0
    expected_stores, expected_status = len(stores), len(status)
    sp, ra = (1, frame_cap), (1, link)
    for index, step in enumerate(steps):
        if step.pc == resume:
            if returned or ra != (1, link) or sp != (1, frame_cap):
                raise ValueError("packet return did not restore the caller's link and stack")
            if not truncated:
                previous = steps[index - 1]
                previous.check(previous.pc, "cjalr", [0, 1, 0], None, "packet return bypassed the link")
            returned = True
        if (returned and step.pc >= guard) or (not returned and step.pc < refusal + 8):
            raise ValueError("packet execution escaped its caller or validator")
        for effect in step.effects:
            parts = effect.split()
            kind = parts[0]
            if kind == "X" and not returned:
                if parts[1] == "1":
                    ra = int(parts[2]), int(parts[3], 16)
                if parts[1] == "2":
                    sp = int(parts[2]), int(parts[3], 16)
                    cursor = sp[1] % _ADDRESS_LIMIT
                    if (sp != (1, frame_cap - frame + cursor) or cursor % 16
                            or not stack_base <= cursor <= frame):
                        raise ValueError("packet validator changed the stack authority")
            if kind not in {"R", "W"}:
                continue
            address, width = int(parts[1], 16), int(parts[2])
            if width not in (1, 2, 4, 8) or len(parts[4]) != width * 2:
                raise ValueError("unexpected packet memory access width")
            if returned and (address >= objects_end or address + width <= frame):
                continue
            if not returned and sp[1] % _ADDRESS_LIMIT <= address and address + width <= frame:
                continue
            key = address, width
            value = int(parts[4], 16)
            if parts[3] != "0":
                raise ValueError("tagged packet IDL access")
            if returned:
                if kind != "R" or status.pop(key, None) != value:
                    raise ValueError("packet caller result readback differs")
            elif kind == "W":
                if stores.pop(key, None) != value:
                    raise ValueError("packet refusal wrote outside its expected result fields")
            else:
                if metadata.get(key) != value:
                    raise ValueError("packet refusal read outside its initialized descriptor fields")
                lengths.discard(key)
                reads += 1
    if not returned or lengths or stores or status:
        raise ValueError("incomplete packet refusal effects or caller readback")
    return {"descriptor_reads": reads, "result_stores": expected_stores, "caller_status_reads": expected_status}


@dataclass(frozen=True)
class Invocation:
    """Checked caller state before the memory-free guard, and the steps after it."""

    guard: int
    refusal: int
    resume: int
    stack_base: int
    objects_end: int
    bases: dict[str, int]
    memory: dict[int, int]
    registers: dict[int, tuple[int, int]]
    setup: list[_Step]
    body: list[_Step]


def invocation(records: Iterable[str], name: str, symbols: Mapping[str, object], result: int,
               layout: dict[str, Any]) -> Invocation:
    """Check the IDL arguments, sealed call and complete guard on normalized retirements."""
    def symbol_address(symbol: str) -> int:
        value = symbols.get(symbol)
        if type(value) is not int or not 0 <= value < _ADDRESS_LIMIT or value % 4:
            raise ValueError(f"missing or invalid packet address {symbol}")
        return value

    guard = symbol_address(composition_packet.CHECKED_ENTRY_SYMBOL)
    resume = symbol_address("__holdfast_packet_caller_resume")
    raw = symbol_address(composition_packet.RAW_ENTRY_SYMBOL)
    refusal = symbol_address(composition_packet.REFUSAL_SYMBOL)
    bound = symbol_address(composition_packet.BOUND_CHECK_SYMBOL)
    if not 16 <= resume < guard < bound < refusal or raw < refusal + 8:
        raise ValueError("invalid development caller and packet entry layout")
    registers: dict[int, tuple[int, int]] = {}
    memory: dict[int, int] = {}
    caller: list[_Step] = []
    callee: list[_Step] = []
    stack_writes: list[tuple[int, int]] = []
    arguments = {arg["register"]: arg for arg in layout["arguments"]}
    for group in trace.instruction_groups(records):
        _, pc_text, word_text = group[0].split()
        pc, word = int(pc_text, 16), int(word_text, 16)
        step = _Step(pc, word, group[1:])
        if pc >= guard or callee:
            callee.append(step)
            continue
        caller.append(step)
        for effect in group[1:]:
            fields = effect.split()
            if fields[0] == "X":
                register = int(fields[1])
                value = int(fields[2]), int(fields[3], 16)
                if register == 2:
                    memory.clear()
                    stack_writes.append(value)
                registers[register] = value
            elif fields[0] == "W":
                address, width = int(fields[1], 16), int(fields[2])
                stored = int(fields[4], 16)
                if width not in (1, 2, 4, 8) or stored.bit_length() > width * 8:
                    raise ValueError("unexpected caller store width or value")
                for offset in range(width):
                    if fields[3] == "0":
                        memory[address + offset] = (stored >> (8 * offset)) & 255
                    else:
                        memory.pop(address + offset, None)
    if not callee or callee[0].pc != guard:
        raise ValueError("packet caller did not reach the checked entry")

    def cursor(register: int) -> int:
        tag, bits = registers.get(register, (0, 0))
        if tag != 1:
            raise ValueError(f"packet caller lacks a tagged c{register}")
        return bits % _ADDRESS_LIMIT

    first = resume - 16
    if len(caller) < 5 * len(arguments) + 4 or not 0 < guard - first < 2048:
        raise ValueError("incomplete packet caller or unreachable checked entry")
    call = (
        ("auipcc", [14, 0], 14, _DEVELOPMENT_PCC | first),
        ("cincoffsetimm", [14, 14, guard - first], 14, _DEVELOPMENT_PCC | guard),
        ("csealentry", [14, 14], 14, _DEVELOPMENT_PCC | _FORWARD | guard),
        ("cjalr", [1, 14, 0], 1, _DEVELOPMENT_PCC | _BACKWARD | resume),
    )
    for index, (op, operands, reg, bits) in enumerate(call):
        caller[index - 4].check(first + index * 4, op, operands, _write(reg, bits, tagged=True),
                                 "packet caller did not seal and call the checked entry")

    bases: dict[str, int] = {}
    frame = cursor(2)
    if len(stack_writes) < 3:
        raise ValueError("missing packet caller stack derivation")
    stack_base, stack_top = (value % _ADDRESS_LIMIT for _, value in stack_writes[-3:-1])
    stack = _data_capability(stack_base, stack_top - stack_base, _STACK)
    if (not stack_base < frame < stack_top or (frame | stack_top) % 16
            or stack_writes[-3:] != [(1, stack - stack_base + at) for at in (stack_base, stack_top, frame)]):
        raise ValueError("packet caller lacks a bounded local stack")
    end = frame
    getters: dict[int, dict[str, int]] = {}
    index = len(caller) - 4 - 5 * len(arguments)
    pc = first - 20 * len(arguments)
    for register, argument in arguments.items():
        base = cursor(register)
        offset = base - frame
        if not 0 <= offset < 2048 or base + argument["bytes"] > stack_top:
            raise ValueError("packet caller argument is outside its derivation frame")
        size = 32 if name == "truncated" and argument["role"] == "packet_descriptor" else argument["bytes"]
        permission = {"read-only": 2, "read-write": 6}[argument["rights"]]
        narrowed = _data_capability(base, size, _STACK)
        masked = _data_capability(base, size, {2: 1, 6: 2}[permission])
        sequence = (
            ("cincoffsetimm", [register, 2, offset], _write(register, stack - stack_base + base, tagged=True)),
            ("addiw", [5, 0, size], _write(5, size)),
            ("csetbounds", [register, register, 5], _write(register, narrowed, tagged=True)),
            ("addiw", [5, 0, permission], _write(5, permission)),
            ("candperm", [register, register, 5], _write(register, masked, tagged=True)),
        )
        for mnemonic, operands, write in sequence:
            caller[index].check(pc, mnemonic, operands, write, f"packet caller c{register} derivation differs from the IDL")
            index += 1
            pc += 4
        getters[register] = {"cgettag": 1, "cgetsealed": 0, "cgetbase": base, "cgetaddr": base,
                             "cgetlen": size, "cgetperm": permission}
        if base < end or base % layout["object_alignment"]:
            raise ValueError("packet caller IDL objects overlap or are misaligned")
        end = base + argument["bytes"]
        if end > _ADDRESS_LIMIT:
            raise ValueError("packet caller IDL object exceeds the physical address space")
        bases[argument["role"]] = base
    if bases["result"] != result:
        raise ValueError("packet caller result cursor differs from the protected report")
    truncated = name == "truncated"
    start = _guard(callee, guard, bound, refusal, raw, getters, truncated)
    if len(callee) <= start or callee[start].pc != (resume if truncated else raw):
        raise ValueError("packet guard transfer differs from the protected entry path")
    return Invocation(guard, refusal, resume, stack_base, end, bases, memory, registers, caller, callee[start:])


def observe(lines: Iterable[str], name: str, symbols: Mapping[str, object], result: int,
            layout: dict[str, Any]) -> dict[str, dict[str, int]]:
    """Check the report-bound development call and the authority actually observed there."""
    call = invocation(trace.iter_commit(lines), name, symbols, result, layout)
    bases, memory, registers = call.bases, call.memory, call.registers

    def initialized(address: int, width: int) -> bytes:
        try:
            return bytes(memory[at] for at in range(address, address + width))
        except KeyError as exc:
            raise ValueError(f"packet caller byte {exc.args[0]:#x} lacks a fresh scalar value") from exc

    arena_size = next(arg["bytes"] for arg in layout["arguments"] if arg["role"] == "arena")
    descriptors: dict[str, dict[str, int]] = {}

    def span(role: str) -> range:
        descriptor = {
            key: int.from_bytes(initialized(bases[role] + field["offset"], field["bytes"]), "little")
            for key, field in layout["descriptor_fields"].items()
        }
        start, size = descriptor["cursor"], descriptor["length"]
        if (start != descriptor["logical_base"] or not 0 < size <= arena_size - start
                or any(descriptor[key] != 1 for key in ("tag", "read_permission", "write_permission"))):
            raise ValueError(f"packet caller {role} does not represent its backing span")
        initialized(bases["arena"] + start, size)
        descriptors[role] = descriptor
        return range(start, start + size)

    destination = span("destination_descriptor")
    packet = span("packet_descriptor")
    overlap = max(destination.start, packet.start) < min(destination.stop, packet.stop)
    if overlap != (name == "overlap") or (len(packet) < 4) != (name != "overlap"):
        raise ValueError("packet caller fixture differs from its declared framing case")
    effects = _return_effects(call.body, resume=call.resume, guard=call.guard, refusal=call.refusal,
                              truncated=name == "truncated", stack_base=call.stack_base,
                              frame_cap=registers[2][1], objects_end=call.objects_end,
                              layout=layout, bases=bases, descriptors=descriptors)
    stack_use = _observe_stack(call.body, call.resume, call.stack_base, registers[2][1],
                               {arg["register"]: registers[arg["register"]][1] for arg in layout["arguments"]})
    return {
        "object_bases": bases,
        "call_effects": effects,
        "stack": stack_use,
        "destination_span": {"arena_offset": destination.start, "bytes": len(destination)},
        "packet_span": {"arena_offset": packet.start, "bytes": len(packet)},
    }
