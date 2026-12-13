# SPDX-License-Identifier: Apache-2.0
"""Check the [retained handoff](../composer/README.md#qualified-copy-activation-observations)
against its exact ELF, target record and retirement stream.
"""

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from vos import (
    boot,
    composition_copy,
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
    executable = image.ExecutableImage(((caller.address, caller.data), (service.address, service.data)))
    projection = boot.project(lines, {}, grants["tohost"].base, image_word=executable.word, strict_trace=True)
    if projection.trace_finding is not None:
        raise ValueError(projection.trace_finding)
    if projection.instruction_findings:
        raise ValueError(f"copy activation retirement differs from the physical image: {projection.instruction_findings[0]}")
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
    if results != [
            ("vos_copy_submit", grants["signal"].base, 4, 0, 0),
            ("vos_copy_take", grants["destination"].base, 1, 0, 123),
            ("vos_copy_take", grants["length"].base, 8, 0, 1),
            ("vos_copy_take", grants["request"].base, 4, 0, 7)]:
        raise ValueError("copy activation stores differ from the granted result writes")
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
