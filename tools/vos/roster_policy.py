# SPDX-License-Identifier: Apache-2.0
"""Check [kernel admission](../../kernel/src/effects.c) before supervisor dispatch."""

import struct
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from vos import (
    boot,
    boot_handoff,
    composer,
    dialect,
    holdfast_packet_caller,
    image,
    jsonc,
    receipts,
    shared_simulator,
    simulator_build,
    supervisor_manifest,
    trace,
)

if TYPE_CHECKING:
    from pathlib import Path

    from vos import roster_rebuild, roster_target


@dataclass(frozen=True)
class Change:
    name: str
    index: int
    value: int


def changes(policy: bytes) -> list[Change]:
    """Exercise each active row of the [installed C layout](supervisor_manifest.py#manifest_bytes)."""
    words = struct.unpack_from("<80I", policy)
    units, delays = words[0], words[60]
    if not 1 < units <= 16 or not 0 < delays <= 16 or words[77] == 0xffffffff:
        raise ValueError("cannot exercise the required supervisor policy families")
    cases = [
        Change("empty", 0, 0), Change("over-capacity", 0, 17),
        Change("empty-restart", 79, 0), Change("unknown-restart", 79, words[79] | (1 << units)),
        Change("escalation", 59, 10), Change("backoff-count", 60, 17),
    ]
    for i in range(units):
        cases.extend((
            Change(f"unknown-unit-{i}", 1 + i, units),
            Change(f"duplicate-unit-{i}", 1 + i, words[1 + (i + 1) % units]),
            Change(f"self-edge-{i}", 17 + i, words[17 + i] | (1 << i)),
        ))
    for i in range(8):
        cases.append(Change(f"response-{i}", 49 + i, 10))
        cases.append(Change(f"clear-threshold-{i}", 41 + i, words[33 + i] + 1))
        if words[41 + i]:
            cases.append(Change(f"threshold-{i}", 33 + i, words[41 + i] - 1))
    cases.extend(Change(f"backoff-{i}", 61 + i, words[77] + 1) for i in range(delays))
    if maximum := max(words[61:61 + delays]):
        cases.append(Change("ceiling", 77, maximum - 1))
    return cases


def variant(payload: bytes, offset: int, change: Change) -> bytes:
    """Preserve every byte except one word of the already located, read-only policy."""
    start = offset + 4 * change.index
    if not 0 <= change.index < 80 or not 0 <= start <= len(payload) - 4 or not 0 <= change.value < 2**32:
        raise ValueError("out-of-range policy control")
    data = change.value.to_bytes(4, "little")
    if data == payload[start:start + 4]:
        raise ValueError(f"unchanged control {change.name}")
    return payload[:start] + data + payload[start + 4:]


def observe(lines: list[str], symbols: dict[str, int], tohost: int, change: Change) -> dict[str, int]:
    """Require the changed read, failed call and exact [terminal adapter](roster_target.py#_adapter) effects."""
    private = symbols["kernel_private"]
    address = symbols[supervisor_manifest.SYMBOL] + change.index * 4
    start, end = symbols["kernel_text_base"], symbols["kernel_text_end"]
    returned, failed, halt = (symbols[key] for key in ("image_manifest_return", "lifecycle_fail", "lifecycle_halt"))
    pcs: list[int] = []
    effects: list[list[tuple[str, tuple[int, ...]]]] = []
    registers: dict[int, tuple[int, int]] = {}
    reads: list[int] = []
    roots: list[tuple[int, str, tuple[int, ...]]] = []
    mtdc: list[tuple[int, tuple[int, ...]]] = []
    for line in lines:
        event = trace.parse_commit_line(line)
        if event is None:
            continue
        kind, order, fields, _ = event
        if kind == "I":
            pc = fields[0]
            if order != len(pcs) or not start <= pc < end or pc in (
                    symbols["k_vos_join_bind"], symbols["vos_restore_dispatch"], symbols["lifecycle_timer_entry"]):
                raise ValueError("policy control escaped kernel initialization")
            if pc == returned and registers.get(10) != (0, 0):
                raise ValueError("kernel accepted the changed policy")
            pcs.append(pc)
            effects.append([])
            continue
        if not pcs or kind == "T":
            raise ValueError("unexpected trap or unissued effect")
        step = len(pcs) - 1
        effects[step].append((kind, fields))
        if kind == "X":
            registers[fields[0]] = fields[1], fields[2]
        elif kind == "S" and fields[0] == dialect.SCRS["mtdc"]:
            mtdc.append((step, fields))
        elif kind in ("R", "W"):
            base, size, tag, value = fields
            if size not in (1, 2, 4, 8) or base % size:
                raise ValueError("invalid kernel access")
            if base & ~7 == private:
                roots.append((step, kind, fields))
            if kind == "R" and base == address:
                if (size, tag, value) != (4, 0, change.value):
                    raise ValueError("kernel read different policy data")
                reads.append(step)
            if kind == "W" and not (private <= base < symbols["kernel_private_end"]
                                    or (base == tohost and pcs[-1] == halt - 4)):
                raise ValueError("unexpected effect outside kernel private memory")
    init = symbols["k_vos_kernel_effect_init"]
    if (pcs[:1] != [start] or pcs.count(init) != 1 or pcs.count(returned) != 1
            or pcs.count(failed) != 1 or not reads
            or not pcs.index(init) < min(reads) <= max(reads) < pcs.index(returned)
            or pcs[pcs.index(returned):] != [returned, returned + 4, *range(failed, halt, 4)]):
        raise ValueError("missing policy read or wrong refusal path")
    # This adapter stores the data root once, reloads it for each C call,
    # then reloads it to construct the bounded report capability.
    if not roots:
        raise ValueError("missing reset data root")
    store, _, root = roots[0]
    publish = len(pcs) - 1
    reload = pcs.index(failed) + 1
    if (root[1:3] != (8, 1) or roots[0][1] != "W" or not 0 < store < pcs.index(init)
            or effects[0] != [("X", (18, 1, root[3]))]
            or any((kind, access) != ("R", root) for _, kind, access in roots[1:-1])
            or roots[-2:] != [(reload, "R", root), (publish - 5, "W", (private, 8, 0, 0))]
            or effects[reload] != [("R", root), ("X", (18, 1, root[3]))]):
        raise ValueError("reset data root load or cleanup differs")
    scr = dialect.SCRS["mtdc"]
    frame = holdfast_packet_caller._data_capability(private, 65536, 9)
    if mtdc != [(store + 1, (scr, 1, frame)), (publish - 3, (scr, 0, 0))]:
        raise ValueError("missing private frame or MTDC cleanup")
    expected = {6: (0, 3), 20: (1, holdfast_packet_caller._data_capability(tohost, 8, 2))}
    for bank in range(2):
        zeros = [("X", (r, 0, 0)) for r in range(16 * bank, 16 * bank + 16) if r and r not in expected]
        if effects[publish - 2 + bank] != zeros:
            raise ValueError("incomplete register cleanup")
    if (effects[publish - 7] != [("X", (20, *expected[20]))]
            or effects[publish - 6] != [("W", (private + 96, 8, 0, 0))]
            or any(registers.get(r) != expected.get(r, (0, 0)) for r in range(1, 32))
            or effects[publish] != [("W", (tohost, 8, 0, 3))]):
        raise ValueError("wrong HTIF grant or publication")
    return {"address": address, "value": change.value, "read_order": reads[0], "read_pc": pcs[reads[0]],
            "init": pcs.index(init), "returned": pcs.index(returned), "refused": pcs.index(failed),
            "root_store": store, "root_reload": reload, "root_clear": publish - 5,
            "mtdc_clear": publish - 3, "register_clear": publish - 1, "published": publish}


def run(root: Path, work: Path, build: Path, source: Path | None, replay: roster_rebuild.Replay,
        lifecycle: roster_target.Lifecycle) -> dict[str, Any]:
    """Enter the already compared kernel directly. The malformed images are unsigned."""
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"
    identity = shared_simulator.read(root, simulator, receipt, source)
    layout, report = replay.layout, replay.report
    policy = layout.manifest
    offset = layout.offsets[layout.sections.index(policy)]
    profile = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if not isinstance(profile, dict) or not isinstance(platform := profile.get("platform"), dict):
        raise TypeError("missing simulator platform")
    platform["instructions_per_tick"] = 1
    config = composer.canonical_bytes(profile)
    if (receipts.digest_bytes(config) != report["configuration_sha256"] or policy.p_flags != image.PF_R
            or policy != lifecycle.sections[3] or layout.entry != lifecycle.symbols["kernel_text_base"]):
        raise ValueError("different profile, kernel entry or policy")
    kernel = lifecycle.sections[0]
    executable = image.ExecutableImage(((kernel.addr, kernel.data),))
    entries = {pc: name for name, pc in report["entries"].items()}
    cases = []
    for change in changes(policy.data):
        blob = variant(replay.payload, offset, change)
        result, drift = boot.observe_staged_image(
            simulator, work, config, blob, entries, layout.tohost, inst_limit=10000, timeout=60,
            executable=executable, keep_trace=True, strict_trace=True, staging_label="policy inputs",
            temporary_prefix="roster-policy-")
        observed = result.projection
        if (drift or result.timed_out or result.returncode != 1 or result.console or observed.console
                or observed.trace_finding is not None or observed.instruction_findings
                or observed.htif_exit != 1 or boot.verdict_code(observed.verdict) != 1
                or observed.events != ["ENTER kernel", "HTIF 0 8 0000000000000003", "EXIT 1"]):
            raise ValueError(f"unexpected policy result for {change.name}: {observed.events}, {observed.verdict}")
        lines = (work / "trace.log").read_text(encoding="utf-8").splitlines()
        if boot.project(lines, entries, layout.tohost, image_word=executable.word, strict_trace=True) != observed:
            raise ValueError("policy trace differs from the observed execution")
        row = observe(lines, lifecycle.symbols, layout.tohost, change)
        cases.append({"case": change.name, "htif_exit": observed.htif_exit, **row,
                      "expected": boot.expected_block(result, receipts.digest_bytes(blob))})
    if identity != shared_simulator.read(root, simulator, receipt, source):
        raise ValueError("policy simulator inputs changed during execution")
    return {"scope": "direct kernel entry with unsigned supervisor policy controls",
            "payload_sha256": receipts.digest_bytes(replay.payload), "compiler_sha256": report["compiler_sha256"],
            "direct_kernel_execution": True,
            "simulator_sha256": receipts.digest(simulator), "simulator_build_sha256": receipts.digest(receipt),
            "profile_sha256": report["configuration_sha256"], "kernel_sha256": receipts.digest_bytes(kernel.data),
            "manifest_sha256": receipts.digest_bytes(policy.data), "manifest_offset": offset,
            "successful_boot": report["expected"], "entry": layout.entry, "tohost": layout.tohost,
            "cases": cases, "signed": False, "supervisor_dispatched": False}
