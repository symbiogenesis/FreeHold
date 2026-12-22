# SPDX-License-Identifier: Apache-2.0
"""Check the [indirect effects](../../docs/assurance/proof-reuse/hardware.md#capability-reachability-from-a-development-snapshot)
of the [private caller](../composer/README.md#private-frame-activation) in its retained executions.

The caller overwrites every merged register and clears every stack tag before
entry. The forward sentry supplies the initial PCC. Only the stack can load
capabilities. Treat every spilled tag as reachable, even if a later revocation
would mask it. No revocation or machine-wide snapshot is inferred from a log.
"""

import gzip
from dataclasses import asdict
from typing import TYPE_CHECKING, Any

from vos import capability_reachability as reach
from vos import composition_copy as product
from vos import composition_copy_activation as activation
from vos import composition_copy_handoff as handoff
from vos import (
    copy_activation,
    copy_service,
    dialect,
    holdfast_packet_caller,
    image,
    ring,
    trace,
)
from vos.receipts import digest_bytes

if TYPE_CHECKING:
    from pathlib import Path

type Registers = dict[int, tuple[int, int]]
type Access = tuple[str, int, int, int]
type Grants = dict[str, activation._Grant]

_WIDTH = {"lbu": 1, "lw": 4, "lwu": 4, "ld": 8, "lc": 8, "sb": 1, "sw": 4, "sd": 8, "sc": 8,
          "amoswap.w.aqrl": 4}
_MASK = (1 << 36) - 1
_BACKWARD = holdfast_packet_caller._BACKWARD


def _expected(grants: Grants, config: copy_service.Config) -> dict[str, list[Access]]:
    """The [slot layout](../../components/copy-service/include/vos_copy_service.h) and a single empty-ring request."""
    ring_base = grants["ring"].base
    stride = 24 + config.maximum
    if stride % 8 or 16 + stride * config.capacity > grants["ring"].size:
        raise ValueError("unsupported copy slot geometry")

    def write(offset: int, width: int, value: int) -> Access:
        return "W", ring_base + offset, width, value

    reset = [write(0, 1, 0), write(1, 1, 0), write(4, 4, 0), write(8, 4, config.generation)]
    for slot in range(config.capacity):
        reset.extend(write(16 + stride * slot + offset, width, 0)
                     for offset, width in ((0, 4), (4, 4), (8, 4), (12, 4), (16, 8)))
    submit = [
        write(16, 4, 0), write(28, 4, 7), write(24, 4, 0), write(16, 4, 1),
        ("R", grants["payload"].base, 1, 123), write(40, 1, 123), write(32, 8, 1),
        write(24, 4, 1), write(16, 4, 2), write(0, 1, 1),
        ("R", ring_base + 4, 4, 0), write(4, 4, 0), ("W", grants["signal"].base, 4, 0)]
    take = [
        write(16, 4, 3), write(20, 4, 1), ("R", ring_base + 40, 1, 123),
        ("W", grants["destination"].base, 1, 123), ("W", grants["length"].base, 8, 1),
        ("W", grants["request"].base, 4, 7), write(20, 4, 0), write(16, 4, 4),
        write(16, 4, 5), write(1, 1, 1)]
    return dict(zip(copy_activation.CALLS, (reset, submit, take), strict=True))


def _data(bits: int, allowed: Grants) -> activation._Grant:
    """Accept exactly the caller's unsealed grants, allowing a one-past cursor."""
    cursor = bits & _MASK
    for grant in allowed.values():
        if (grant.base <= cursor <= grant.base + grant.size
                and bits == grant.bits() + cursor - grant.base):
            return grant
    raise ValueError(f"tagged value outside the active copy grants: {bits:#x}")


def _snapshot(registers: Registers, cells: dict[int, int], allowed: Grants,
              sentry: activation._Grant, links: dict[int, reach.Span], pc: int) -> dict[str, Any]:
    """Walk the initial or high-water stack with load transitivity and no tag masking."""
    empty = reach.Capability((0, 0), 0, False, (), "unsealed")
    code = (sentry.base, sentry.base + sentry.size)
    stack = allowed["service_stack"]

    def decode(bits: int) -> reach.Capability:
        if bits in links:
            return reach.Capability(links[bits], bits & _MASK, True, ("execute", "read"), "sentry")
        grant = _data(bits, allowed)
        permissions = {1: ("read",), 2: ("read", "write"),
                       9: ("read", "write", "store-capability", "store-local-capability",
                           "load-capability", "load-global", "load-mutable")}[grant.permissions]
        return reach.Capability((grant.base, grant.base + grant.size), bits & _MASK, True,
                                tuple(sorted(permissions)), "unsealed")

    if registers.keys() != set(range(1, 32)):
        raise ValueError("incomplete copy root roster")
    roots = {f"c{i}": decode(bits) if tag else empty for i, (tag, bits) in registers.items()}
    roots["pcc"] = reach.Capability(code, pc, True, ("execute", "read"), "unsealed")
    memory = {a: decode(cells[a]) if a in cells else empty for a in range(stack.base, stack.base + stack.size, 8)}
    bits = {c.bounds[0] & ~7: False for c in memory.values() if c.tag}
    reached = reach._walk(roots, reach.Memory(memory, (), bits))
    policy = (reach.Interval(code, ("read", "execute")), *(
        reach.Interval((g.base, g.base + g.size), ("read",) if name == "payload" else ("read", "write"))
        for name, g in allowed.items()))
    observed, excess = reach._authority(reached, policy)
    if excess:
        raise ValueError(f"excess copy authority: {excess[0]}")
    return {"direct": [asdict(row) for row in observed], "tagged_slots": len(cells),
            "paths": [asdict(row) for row in reached if len(row.path) > 1],
            "roots": {name: asdict(cap) for name, cap in roots.items() if cap.tag}}


def _access(pc: int, word: int, group: list[str], registers: Registers, allowed: Grants,
            cells: dict[int, int], effects: list[Access]) -> tuple[int, int]:
    """Bind each effect to its instruction, live base, displacement and transferred value."""
    rows = [name for name in _WIDTH if word & dialect.TABLE[name].mask == dialect.TABLE[name].word]
    traffic = [line for line in group[1:] if line.startswith(("R ", "W "))]
    if not rows and not traffic:
        return 0, 0
    if len(rows) != 1:
        raise ValueError(f"unexpected copy memory instruction at {pc:#x}")
    op, = rows
    swap = op == "amoswap.w.aqrl"
    store = op.startswith("s")
    rd, rs1, rs2 = word >> 7 & 31, word >> 15 & 31, word >> 20 & 31
    tag, base = registers.get(rs1, (0, 0))
    grant = _data(base, allowed) if tag else None
    expected = "RW" if swap else "W" if store else "R"
    if grant is None or "".join(line[0] for line in traffic) != expected:
        raise ValueError(f"missing copy authority or memory effect at {pc:#x}")
    for line in traffic:
        event = trace.parse_commit_line(line)
        if event is None:
            raise ValueError("malformed copy memory effect")
        kind, _, (address, width, tagged, value), _ = event
        offset = address - (base & _MASK)
        operands = [rd, rs2, rs1] if swap else [rs2 if store else rd, offset, rs1]
        if (width != _WIDTH[op] or address % width or not grant.base <= address < address + width <= grant.base + grant.size
                or (kind == "W" and grant.permissions == 1) or (swap and offset != 0)
                or not -2048 <= offset < 2048 or word != dialect.encode(op, operands, pc)):
            raise ValueError(f"copy instruction and authorized access disagree at {pc:#x}")
        if kind == "W":
            source_tag, source = registers.get(rs2, (0, 0))
            if tagged != (source_tag if op == "sc" else 0) or value != source % (1 << (8 * width)):
                raise ValueError(f"copy store differs from source register at {pc:#x}")
        else:
            result = value
            if (op == "lw" or swap) and value & (1 << 31):
                result |= 0xffffffff00000000
            if group[-1] != f"X {rd} {tagged} {result:016X}":
                raise ValueError(f"copy load differs from destination register at {pc:#x}")
        if grant == allowed["service_stack"]:
            if kind == "W":
                cells.pop(address & ~7, None)
                if tagged:
                    cells[address] = value
            elif op == "lc" and (not tagged or cells.get(address) != value):
                raise ValueError("copy reload lacks the live tagged spill")
        elif (kind == "W" or grant != allowed["ring"] or swap or address >= grant.base + 40):
            effects.append((kind, address, width, value))
    return int(op == "sc"), int(op == "lc")


def _call(loads: image.FixedElfLoads, grants: Grants, name: str, expected: list[Access], registers: Registers,
          previous: int, groups: list[list[str]], resume: int, *, aborted: bool) -> dict[str, Any]:
    caller, _, service = loads.segments
    sentry = grants[name]
    stack = grants["service_stack"]
    allowed = {role: grants[role] for role in activation._CALLS[name].values()}
    allowed["service_stack"] = stack
    outer = activation._Grant(caller.address, len(caller.data), 13, previous + 4, _BACKWARD)
    links = {outer.bits(): (caller.address, caller.address + len(caller.data))}
    pending = [outer.bits()]
    cells: dict[int, int] = {}
    effects: list[Access] = []
    stores = reloads = 0
    displacement = 0
    top = stack.bits() + stack.size
    entry = _snapshot(registers, cells, allowed, sentry, links, sentry.cursor)
    peak = entry
    if int(groups[0][0].split()[1], 16) != sentry.cursor:
        raise ValueError("copy sentry entry differs")
    for index, group in enumerate(groups):
        _, addr, insn = group[0].split()
        pc, word = int(addr, 16), int(insn, 16)
        if not pending:
            raise ValueError("service continued after returning to caller")
        next_pc = int(groups[index + 1][0].split()[1], 16) if index + 1 < len(groups) else resume
        saved, loaded = _access(pc, word, group, registers, allowed, cells, effects)
        stores += saved
        reloads += loaded
        call = dialect.TABLE["cjal"]
        if word & call.mask == call.word and (word >> 7 & 31) == 1:
            link = activation._Grant(service.address, len(service.data), 10, pc + 4, _BACKWARD)
            if word != dialect.encode("cjal", [1, next_pc], pc) or group[1:] != [f"X 1 1 {link.bits():016X}"]:
                raise ValueError("internal copy call target or return link differs")
            links[link.bits()] = service.address, service.address + len(service.data)
            pending.append(link.bits())
        if word == dialect.encode("cjalr", [0, 1, 0], pc):
            target = pending.pop()
            if registers[1] != (1, target) or next_pc != target & _MASK:
                raise ValueError("copy return used a different continuation")
        for line in group[1:]:
            if line.startswith("X "):
                _, reg, tag, raw = line.split()
                bits = int(raw, 16)
                if tag == "1" and bits not in links:
                    _data(bits, allowed)
                if reg == "2" and not aborted:
                    if tag != "1" or not top - stack.size <= bits <= top:
                        raise ValueError("copy stack pointer left the granted stack")
                    displacement = max(displacement, top - bits)
                registers[int(reg)] = int(tag), bits
        if len(cells) > peak["tagged_slots"]:
            peak = _snapshot(registers, cells, allowed, sentry, links, next_pc)
    if aborted:
        if effects or pending != [outer.bits()] or cells != {stack.base + stack.size - 8: outer.bits()}:
            raise ValueError("copy abort changed public state or lost the return spill")
    elif pending or effects != expected:
        raise ValueError(f"copy sealed call effects or continuation differ at {name}")
    return {"entry": name, "call_pc": previous, "sentry": sentry.describe(),
            "outcome": "trap" if aborted else "return", "resume_pc": resume,
            "entry_state": entry, "peak_state": peak, "capability_stores": stores,
            "capability_loads": reloads, "public_effects": effects,
            "stack_displacement_bytes": None if aborted else displacement}


def _calls(loads: image.FixedElfLoads, offsets: dict[str, int], config: copy_service.Config,
           lines: list[str], *, fault: str | None) -> list[dict[str, Any]]:
    """Consume the caller path and scrubs already verified by the activation observer."""
    _, data, service = loads.segments
    _, grants = activation._private_grants(data, service, offsets)
    expected = _expected(grants, config)
    entries = copy_activation.CALLS
    if fault is not None:
        entries = entries[:entries.index(fault) + 1]
    registers: Registers = {}
    reports: list[dict[str, Any]] = []
    pending: list[list[str]] = []
    previous = 0
    for group in trace.instruction_groups(trace.iter_commit(lines)):
        pc = int(group[0].split()[1], 16)
        if service.address <= pc < service.address + len(service.data):
            pending.append(group)
            continue
        if pending:
            if len(reports) >= len(entries):
                raise ValueError("unexpected extra copy call")
            name = entries[len(reports)]
            reports.append(_call(loads, grants, name, expected[name], registers, previous,
                                 pending, pc, aborted=name == fault))
            pending.clear()
        for line in group[1:]:
            if line.startswith("X "):
                _, reg, tag, raw = line.split()
                registers[int(reg)] = int(tag), int(raw, 16)
        previous = pc
    if pending or len(reports) != len(entries):
        raise ValueError("incomplete copy call observations")
    return reports


def retained(root: Path) -> dict[str, Any]:
    """Require both original lower-placement executions and the matching ring declaration."""
    inputs: dict[Path, bytes] = {}
    cleanup, source = product._retained_report(root, inputs, handoff._CLEANUP, handoff._CLEANUP_SHA256)
    directory = (root / handoff._CLEANUP).parent
    manifest = directory / "manifest.json"
    files = product._object(manifest, inputs[manifest])["files"]

    def read(name: str) -> bytes:
        return gzip.decompress(product._capture(inputs, directory / name, files[name]["stored_sha256"]))

    declaration, = (sha for name, sha in cleanup["inputs"].items() if name.endswith("/" + ring.DECLARATION))
    product._capture(inputs, root / ring.DECLARATION, declaration)
    config = copy_service.configuration(root)
    offsets = cleanup["public_entry_offsets"]
    cases: dict[str, Any] = {}
    body = b""
    for stem, fault in (("success", None), ("aborted", copy_activation.CALLS[0])):
        reference = cleanup["results"]["lower" if fault is None else f"lower-{fault}"]
        elf = read(stem + ".elf.gz")
        raw = read(stem + ".log.gz")
        if digest_bytes(elf) != reference["image_sha256"] or digest_bytes(raw) != reference["replay_sha256"]:
            raise ValueError("copy image or trace does not match retained execution")
        loads = image.read_fixed_loads(elf)
        if fault is None:
            body = loads.segments[2].data[:cleanup["service_body_bytes"]]
            if digest_bytes(body) != cleanup["service_body_sha256"]:
                raise ValueError("unexpected copy body")
        lines = raw.decode().splitlines()
        observed = activation.observe_isolated(loads, offsets, body, config.generation, lines, fault=fault)
        memory = handoff._memory(loads.segments[1], lines)
        calls = _calls(loads, offsets, config, lines, fault=fault)
        cases[stem] = {"image_sha256": digest_bytes(elf), "trace_sha256": digest_bytes(raw),
                       "stack_scrub_bytes": observed["stack_scrub_bytes"], "memory": memory, "calls": calls}
    product._stable(inputs)
    return {"scope": "retained private copy calls", "source": source, "model": cleanup["model"]["revision"],
            "ring_sha256": declaration, "cases": cases, "machine_snapshot": False, "production_admission": False}
