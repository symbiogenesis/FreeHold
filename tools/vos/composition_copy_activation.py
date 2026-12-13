# SPDX-License-Identifier: Apache-2.0
"""Check the [retained handoff](../composer/README.md#qualified-copy-activation-observations)
against its exact ELF, target record and retirement stream.
"""

from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from vos import (
    boot,
    composition_copy,
    copy_activation,
    copy_envelope,
    copy_target,
    dialect,
    holdfast_packet_caller,
    image,
    trace,
)
from vos import composition as production

# The [development controller](../../docs/implementation/retained-evidence/m71a-copy-activation-20261129/driver.py.txt)
# fixes the caller frame, argument slots and the three sentries. Permission
# codes below are packed fields, including the global bit where applicable.
_CALLS: Final = {
    "vos_copy_init_generation": {10: "ring"},
    "vos_copy_submit": {10: "ring", 14: "payload", 17: "signal"},
    "vos_copy_take": {10: "ring", 11: "destination", 13: "length", 14: "request"},
}
_STACK_BYTES: Final = 4096
_SMALL: Final = ("payload", "destination", "signal", "length", "request", "tohost")


@dataclass(frozen=True)
class _Grant:
    base: int
    size: int
    permissions: int
    cursor: int
    sentry: int = 0

    def bits(self) -> int:
        if not self.base <= self.cursor < self.base + self.size:
            raise ValueError("copy activation cursor outside grant")
        packed = holdfast_packet_caller._data_capability(self.base, self.size, self.permissions)
        return (packed + self.cursor - self.base) | self.sentry

    def describe(self) -> dict[str, int]:
        return {"base": self.base, "bytes": self.size, "permission_code": self.permissions,
                "cursor": self.cursor, "packed": self.bits()}


def _grants(data: image.LoadSegment, service: image.LoadSegment,
            entries: dict[str, int], service_bytes: int) -> tuple[_Grant, dict[str, _Grant]]:
    stack = data.address + copy_target.RING_BYTES
    payload = stack + _STACK_BYTES
    if (data.address + len(data.data) != payload + len(_SMALL) * 8
            or data.data != bytes(payload - data.address) + b"\x7b" + bytes(len(_SMALL) * 8 - 1)):
        raise ValueError("copy activation initializer differs from the caller layout")
    frame = _Grant(stack, _STACK_BYTES, 9, payload - 128)
    grants = {"ring": _Grant(data.address, copy_target.RING_BYTES, 18, data.address)}
    for index, name in enumerate(_SMALL):
        base = payload + 8 * index
        grants[name] = _Grant(base, 8, 17 if name == "payload" else 18, base)
    for name in _CALLS:
        grants[name] = _Grant(service.address, service_bytes, 26, entries[name], holdfast_packet_caller._FORWARD)
    return frame, grants


def _project(caller: image.LoadSegment, service: image.LoadSegment, tohost: int, lines: list[str]) -> boot.Projection:
    executable = image.ExecutableImage(((caller.address, caller.data), (service.address, service.data)))
    projection = boot.project(lines, {}, tohost, image_word=executable.word, strict_trace=True)
    if projection.trace_finding is not None:
        raise ValueError(projection.trace_finding)
    if projection.instruction_findings:
        raise ValueError(f"copy activation retirement differs from the physical image: {projection.instruction_findings[0]}")
    return projection


def _check_results(grants: dict[str, _Grant], results: list[tuple[str, int, int, int, int]]) -> None:
    if results != [
            ("vos_copy_submit", grants["signal"].base, 4, 0, 0),
            ("vos_copy_take", grants["destination"].base, 1, 0, 123),
            ("vos_copy_take", grants["length"].base, 8, 0, 1),
            ("vos_copy_take", grants["request"].base, 4, 0, 7)]:
        raise ValueError("copy activation stores differ from the granted result writes")


def observe(loads: image.FixedElfLoads, offsets: dict[str, int], lines: list[str], *,
            caller_bytes: int = 4096, service_bytes: int = 8192) -> dict[str, Any]:
    """Compare one development handoff to its stated code bounds. The caller owns input identity."""
    if len(loads.segments) != 3:
        raise ValueError("copy activation requires caller text, caller data and service text")
    caller, data, service = loads.segments
    rx = image.PF_R | image.PF_X
    if (loads.entry != caller.address or (caller.flags, data.flags, service.flags) != (rx, image.PF_R | image.PF_W, rx)
            or not 0 < len(caller.data) <= caller_bytes or not 0 < len(service.data) <= service_bytes
            or caller.address + caller_bytes > data.address):
        raise ValueError("copy activation load layout differs")
    if (set(offsets) != set(copy_envelope.PUBLIC_ENTRIES) or len(set(offsets.values())) != len(offsets)
            or any(offset % 4 or not 0 <= offset <= len(service.data) - 4 for offset in offsets.values())):
        raise ValueError("copy activation public entry outside service text or aliased")
    entries = {name: service.address + offset for name, offset in offsets.items()}
    frame, grants = _grants(data, service, entries, service_bytes)
    slots = {frame.cursor + 8 * index: grant.bits() for index, grant in enumerate(grants.values())}
    initialized: set[int] = set()
    registers: dict[int, tuple[int, int]] = {}
    projection = _project(caller, service, grants["tohost"].base, lines)
    calls: list[dict[str, Any]] = []
    link: _Grant | None = None
    results: list[tuple[str, int, int, int, int]] = []
    previous: tuple[int, int] | None = None
    retired = writes = 0
    terminated = False
    for group in trace.instruction_groups(trace.iter_commit(lines)):
        _, pc_text, instruction = group[0].split()
        pc, word = int(pc_text, 16), int(instruction, 16)
        if terminated or (previous is None and pc != loads.entry):
            raise ValueError("copy activation entry or termination differs")
        inside = pc >= service.address
        if inside and link is None:
            if previous is None or len(calls) >= len(_CALLS) or initialized != slots.keys():
                raise ValueError("unexpected copy activation entry or incomplete frame")
            call_pc, call_word = previous
            name = tuple(_CALLS)[len(calls)]
            link = _Grant(caller.address, caller_bytes, 26, call_pc + 4, holdfast_packet_caller._BACKWARD)
            if (pc != entries[name] or call_word != dialect.encode("cjalr", [1, 30, 0], call_pc)
                    or registers.get(30) != (1, grants[name].bits()) or registers.get(1) != (1, link.bits())):
                raise ValueError(f"copy activation sentry or sealed link differs at {name}")
            if (registers.get(2) != (1, frame.bits()) or any(registers.get(reg) != (0, 0) for reg in (3, 4))
                    or any(registers.get(reg) != (1, grants[role].bits()) for reg, role in _CALLS[name].items())):
                raise ValueError(f"copy activation stack, root clearance or argument grant differs at {name}")
            calls.append({"entry": name, "pc": pc, "caller_pc": call_pc, "return_pc": link.cursor,
                          "observed_tagged_registers": {f"c{reg}": bits for reg, (tag, bits) in registers.items() if tag},
                          "arguments": {f"c{reg}": role for reg, role in _CALLS[name].items()}})
        elif not inside and link is not None:
            if (previous is None or pc != link.cursor
                    or previous[1] != dialect.encode("cjalr", [0, 1, 0], previous[0])
                    or registers.get(1) != (1, link.bits()) or registers.get(2) != (1, frame.bits())
                    or registers.get(10) != (0, 1)):
                raise ValueError("copy activation return, stack restoration or result differs")
            link = None
        retired += int(inside)
        for effect in group[1:]:
            if terminated:
                raise ValueError("copy activation effect after terminal HTIF write")
            fields = effect.split()
            if fields[0] == "X":
                registers[int(fields[1])] = int(fields[2]), int(fields[3], 16)
            elif fields[0] == "T":
                raise ValueError("copy activation trapped")
            elif fields[0] == "W":
                address, width = int(fields[1], 16), int(fields[2])
                tag, value = int(fields[3]), int(fields[4], 16)
                end = address + width
                if width not in (1, 2, 4, 8) or value.bit_length() > width * 8:
                    raise ValueError("invalid copy activation store")
                if frame.cursor <= address < frame.base + frame.size:
                    if (inside or calls or address in initialized or width != 8 or tag != 1
                            or slots.get(address) != value):
                        raise ValueError("copy activation caller frame grant differs or was overwritten")
                    initialized.add(address)
                elif address == grants["tohost"].base:
                    if inside or len(calls) != len(_CALLS) or (width, tag, value) != (8, 0, 1):
                        raise ValueError("unexpected copy activation HTIF write")
                    terminated = True
                elif not (frame.base <= address < end <= frame.cursor
                          or data.address <= address < end <= frame.base):
                    if not inside:
                        raise ValueError("copy activation store outside writable grants")
                    results.append((calls[-1]["entry"], address, width, tag, value))
                writes += 1
        previous = pc, word
    if not terminated or link is not None or projection.htif_exit != 0 or projection.verdict != "SUCCESS":
        raise ValueError("incomplete copy activation")
    _check_results(grants, results)
    return {
        "trace_digest": projection.trace_digest, "public_abi_addresses": entries, "stack": frame.describe(),
        "caller_frame": {role: {"address": frame.cursor + 8 * index, **grant.describe()}
                         for index, (role, grant) in enumerate(grants.items())},
        "calls": calls, "retired_service_words": retired, "writes_within_granted_extents": writes,
        "result_writes": [{"entry": name, "address": base, "bytes": width, "value": value}
                          for name, base, width, _, value in results],
        "unbacked_service_bytes": service_bytes - len(service.data),
        "unbacked_caller_bytes": caller_bytes - len(caller.data),
    }


def _private_grants(data: image.LoadSegment, service: image.LoadSegment,
                    offsets: dict[str, int]) -> tuple[_Grant, dict[str, _Grant]]:
    stack = data.address + copy_target.RING_BYTES
    frame = _Grant(stack + _STACK_BYTES, 128, 9, stack + _STACK_BYTES)
    payload = frame.base + frame.size
    grants = {"ring": _Grant(data.address, copy_target.RING_BYTES, 2, data.address)}
    for index, (name, size) in enumerate(zip(_SMALL, (1, 1, 4, 8, 4, 8), strict=True)):
        base = payload + 8 * index
        grants[name] = _Grant(base, size, 1 if name == "payload" else 2, base)
    for name in _CALLS:
        grants[name] = _Grant(service.address, len(service.data), 10, service.address + offsets[name],
                              holdfast_packet_caller._FORWARD)
    grants["service_stack"] = _Grant(stack, _STACK_BYTES, 9, stack)
    return frame, grants


def _check_transfer(registers: dict[int, tuple[int, int]], grants: dict[str, _Grant],
                    name: str, generation: int) -> None:
    """Check every merged register immediately before the linked call."""
    expected: dict[int, tuple[int, int]] = dict.fromkeys(range(1, 32), (0, 0))
    expected[1] = (1, grants[name].bits())
    # The stack starts one past the last byte. It grows down on the first spill.
    expected[2] = (1, grants["service_stack"].bits() + _STACK_BYTES)
    for reg, role in _CALLS[name].items():
        expected[reg] = (1, grants[role].bits())
    scalar = {"vos_copy_init_generation": {11: generation},
              "vos_copy_submit": {11: generation, 12: 7, 13: 0, 15: 1, 16: 1},
              "vos_copy_take": {12: 1}}
    for reg, value in scalar[name].items():
        expected[reg] = (0, value)
    if registers != expected:
        raise ValueError(f"isolated copy register transfer differs at {name}")


def _caller_path(controller: copy_activation.Controller, stack: _Grant) -> Iterator[tuple[int, int | None]]:
    """Expand the successful caller path and pair each required scrub with its address."""
    symbols = controller.symbols
    cursor = symbols["_start"][1]
    for index in range(len(_CALLS)):
        for phase in ("prepare", "cleanup"):
            loop = symbols[f"{phase}_{index}"][1]
            for pc in range(cursor, loop, 4):
                yield pc, None
            for offset in range(0, stack.size, 8):
                yield loop, stack.base + offset
                for pc in range(loop + 4, loop + 16, 4):
                    yield pc, None
            cursor = loop + 16
    for pc in range(cursor, symbols["failed"][1], 4):
        yield pc, None
    for pc in range(symbols["finish"][1], symbols["halt"][1], 4):
        yield pc, None


def observe_isolated(loads: image.FixedElfLoads, offsets: dict[str, int], body: bytes,
                     generation: int, lines: list[str]) -> dict[str, Any]:
    """Check a complete controller and the observed [switcher transfers](../../docs/implementation/contracts/purecap-abi.md#4-calls-and-returns).

    The producer supplies the independently bound service body and offsets.
    """
    if len(loads.segments) != 3:
        raise ValueError("isolated copy activation requires exactly three loads")
    caller, data, service = loads.segments
    controller = copy_activation.controller(loads.entry, offsets, body, generation)
    rx = image.PF_R | image.PF_X
    address = loads.entry + copy_activation.SERVICE_OFFSET
    if (caller != image.LoadSegment(loads.entry, rx, controller.text)
            or data != image.LoadSegment(loads.entry + copy_activation.DATA_OFFSET,
                                         image.PF_R | image.PF_W, controller.initializer)
            or service != image.LoadSegment(address, rx, copy_activation.padded(body, address))):
        raise ValueError("isolated copy physical loads differ")
    frame, grants = _private_grants(data, service, offsets)
    stack = grants["service_stack"]
    slots = {frame.base + 8 * index: grant.bits() for index, grant in enumerate(grants.values())}
    initialized: set[int] = set()
    tohost = grants["tohost"].base
    projection = _project(caller, service, tohost, lines)
    registers: dict[int, tuple[int, int]] = {}
    results: list[tuple[str, int, int, int, int]] = []
    calls: list[dict[str, Any]] = []
    previous: tuple[int, int] | None = None
    link: _Grant | None = None
    path = _caller_path(controller, stack)
    scrub_bytes = 0
    bound = terminated = False
    retired = reads = writes = 0
    for group in trace.instruction_groups(trace.iter_commit(lines)):
        _, pc_text, instruction = group[0].split()
        pc, word = int(pc_text, 16), int(instruction, 16)
        if terminated or (previous is None and pc != loads.entry):
            raise ValueError("isolated copy entry or termination differs")
        inside = pc >= service.address
        if inside:
            if link is None:
                raise ValueError("isolated copy entry without a call")
            if previous is not None and previous[0] < service.address and pc != grants[calls[-1]["entry"]].cursor:
                raise ValueError("isolated copy public entry differs")
        else:
            expected_pc, scrub = next(path, (None, None))
            if pc != expected_pc:
                raise ValueError("isolated copy caller path differs")
            if scrub is not None:
                if not bound or group[1:] != [f"W {scrub:016X} 8 0 0000000000000000"]:
                    raise ValueError("isolated copy stack scrub differs")
                scrub_bytes += 8
                previous = pc, word
                continue
        if link is not None and not inside:
            if (previous is None or pc != link.cursor
                    or previous[1] != dialect.encode("cjalr", [0, 1, 0], previous[0])
                    or registers.get(1) != (1, link.bits())
                    or registers.get(2) != (1, stack.bits() + stack.size)
                    or registers.get(10) != (0, 1)
                    or word != dialect.encode("cspecialrw", [31, dialect.SCRS["mtdc"], 0], pc)
                    or group[1:] != [f"X 31 1 {frame.bits():016X}"]):
                raise ValueError("isolated copy return or protected frame recovery differs")
            link = None
        if not inside and word == dialect.encode("cjalr", [1, 1, 0], pc):
            index = len(calls)
            if (index >= len(_CALLS) or pc != controller.symbols[f"call_{index}"][1]
                    or not bound or initialized != slots.keys() or scrub_bytes != (2 * index + 1) * stack.size):
                raise ValueError("isolated copy call lacks its frame or stack initialization")
            name = tuple(_CALLS)[index]
            _check_transfer(registers, grants, name, generation)
            link = _Grant(caller.address, len(caller.data), 13, pc + 4, holdfast_packet_caller._BACKWARD)
            if group[1:] != [f"X 1 1 {link.bits():016X}"]:
                raise ValueError("isolated copy local backward link differs")
            calls.append({"entry": name, "pc": grants[name].cursor, "caller_pc": pc,
                          "link": link.describe(), "arguments": {f"c{r}": v for r, v in _CALLS[name].items()}})
        retired += int(inside)
        for effect in group[1:]:
            if terminated:
                raise ValueError("isolated copy effect after HTIF")
            fields = effect.split()
            if fields[0] == "X":
                registers[int(fields[1])] = int(fields[2]), int(fields[3], 16)
            elif fields[0] == "S" and int(fields[1]) == dialect.SCRS["mtdc"]:
                if (bound or inside or initialized != slots.keys()
                        or (int(fields[2]), int(fields[3], 16)) != (1, frame.bits())):
                    raise ValueError("isolated copy MTDC binding differs")
                bound = True
            elif fields[0] == "T" or (inside and fields[0] in ("C", "S")):
                raise ValueError("isolated copy trap or service control effect")
            elif fields[0] in ("R", "W"):
                addr, width = int(fields[1], 16), int(fields[2])
                tag, value = int(fields[3]), int(fields[4], 16)
                end = addr + width
                store = fields[0] == "W"
                if width not in (1, 2, 4, 8) or value.bit_length() > width * 8 or (tag and width != 8):
                    raise ValueError("invalid isolated copy memory effect")
                if inside:
                    name = calls[-1]["entry"]
                    reads += int(not store)
                    writes += int(store)
                    if stack.base <= addr < end <= stack.base + stack.size:
                        continue
                    if tag or not any(grants[role].base <= addr < end <= grants[role].base + grants[role].size
                                      for role in _CALLS[name].values()):
                        raise ValueError(f"isolated copy service access outside {name} grants")
                    if store and not (data.address <= addr < end <= stack.base):
                        results.append((name, addr, width, tag, value))
                elif store:
                    if addr in slots:
                        if bound or addr in initialized or (width, tag, value) != (8, 1, slots[addr]):
                            raise ValueError("isolated copy private frame grant differs")
                        initialized.add(addr)
                    elif addr == tohost:
                        if len(calls) != len(_CALLS) or (width, tag, value) != (8, 0, 1):
                            raise ValueError("isolated copy HTIF write differs")
                        terminated = True
                    else:
                        raise ValueError("isolated copy unexpected caller store")
        previous = pc, word
    if (not terminated or link is not None or next(path, None) is not None
            or scrub_bytes != 2 * len(_CALLS) * stack.size
            or projection.htif_exit != 0 or projection.verdict != "SUCCESS"):
        raise ValueError("incomplete isolated copy activation")
    _check_results(grants, results)
    return {"trace_digest": projection.trace_digest, "private_frame": frame.describe(),
            "grants": {name: grant.describe() for name, grant in grants.items()},
            "calls": calls, "stack_scrub_bytes": scrub_bytes, "retired_service_words": retired,
            "service_reads": reads, "service_writes": writes, "result_writes": results,
            "authenticated_handoff": False, "installed_authority": None, "production_admission": False}


def inspect(root: Path, elf: Path, replay: Path, *, require_contained_code: bool = False) -> dict[str, Any]:
    """Read only a pinned development activation. No current build or installed authority follows."""
    inputs: dict[Path, bytes] = {}
    activation, receipt = composition_copy._retained_report(
        root, inputs, composition_copy.QUALIFIED_ACTIVATION, composition_copy.QUALIFIED_ACTIVATION_SHA256)
    target_path = Path(composition_copy.QUALIFIED_ACTIVATION).with_name("target-record.json").as_posix()
    target, target_ref = composition_copy._retained_report(
        root, inputs, target_path, composition_copy.QUALIFIED_ACTIVATION_SHA256)
    artifacts = {Path(path).name: sha for path, sha in activation["inputs_sha256"].items()}
    if (artifacts["target-record.json"] != target_ref["sha256"]
            or artifacts["source-record.json"] != target["source_record_sha256"]
            or artifacts["package.s"] != target["assembly_sha256"]):
        raise ValueError("copy activation target record differs from its producer binding")
    blob = composition_copy._capture(inputs, elf.absolute())
    identity = production.digest(blob)
    matches = [(case, row) for case, row in activation["results"].items() if row["image_sha256"] == identity]
    if len(matches) != 1:
        raise ValueError("copy activation requires one exact retained ELF")
    (case, expected), = matches
    raw = composition_copy._capture(inputs, replay.absolute(), expected["trace_sha256"])
    loads = image.read_fixed_loads(blob)
    assembly = target["assembly_observation"]
    observation = observe(loads, assembly["public_entry_offsets"], raw.decode("utf-8").splitlines())
    service = loads.segments[-1]
    code = production.digest(service.data)
    if (service.address != int(expected["copy_base"], 16) or code != expected["code_sha256"]
            or code != assembly["sections"][".text"]["sha256"] or len(service.data) != expected["code_bytes"]
            or len(service.data) != assembly["sections"][".text"]["bytes"]
            or assembly["sections"][".data"]["bytes"] or expected["htif_exit"] != 0
            or [call["entry"] for call in observation["calls"]] != expected["calls"]
            or any(observation[key] != expected[key] for key in (
                "trace_digest", "retired_service_words", "writes_within_granted_extents"))):
        raise ValueError("copy activation observations differ from the qualified replay")
    if require_contained_code and (observation["unbacked_service_bytes"] or observation["unbacked_caller_bytes"]):
        raise ValueError("copy activation executable authority extends beyond the loaded code")
    composition_copy._stable(inputs)
    return {"schema_version": 1, "kind": "retained-copy-activation-observation", "case": case,
            "activation_receipt": receipt, "target_record": target_ref,
            "source_record_sha256": target["source_record_sha256"],
            "image_sha256": identity, "trace_sha256": expected["trace_sha256"], "entry": loads.entry,
            "loads": [{"base": segment.address, "bytes": len(segment.data), "flags": segment.flags,
                       "sha256": production.digest(segment.data)} for segment in loads.segments],
            "service_hex": service.data.hex(), **observation,
            "authenticated_handoff": False, "installed_authority": None, "production_admission": False}
