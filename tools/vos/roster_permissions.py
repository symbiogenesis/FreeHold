# SPDX-License-Identifier: Apache-2.0
"""Run the [read-only supervisor checks](../../docs/assurance/proof-reuse/hardware.md#read-only-supervisor-grants-across-restart)
on the bounded development simulator. Each test image is unsigned and enters the kernel directly.
"""

import struct
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, override

from vos import (
    asm,
    block_authority,
    boot,
    boot_handoff,
    capcauses,
    composer,
    composition_copy,
    dialect,
    encoding_sites,
    image,
    jsonc,
    kernel_effects,
    kernel_restore,
    receipts,
    roster_grants,
    roster_rebuild,
    roster_stops,
    roster_supervisor,
    roster_target,
    shared_simulator,
    simulator_build,
    supervisor_context,
    trace,
)

_LIMIT: Final = 2_000_000
_SEQUENCE: Final = (0, 1, 2, 2, 3)
_NOW: Final = supervisor_context.ACK.index("NOW")
_DEADLINE: Final = supervisor_context.ACK.index("DEADLINE")
_EPOCH: Final = supervisor_context.ACK.index("EPOCH")
_ORDINARY: Final = "ef977bbde6e51b667a8dc4e679a34b1d6eabbdd3e84616f025cf3282fe788fbf"


@dataclass(frozen=True)
class Probe:
    visit: int
    register: int
    blob: bytes
    code: bytes
    labels: dict[str, int]
    changes: list[dict[str, int]]


def _calls(code: image.FixedSection, end: int) -> list[int]:
    sites = encoding_sites.inspect_text(code.data[:end - code.addr], code.addr, {})
    return [args[1] for op, args in sites.values() if op == "cjal" and args[0] == 1]


def variant(replay: roster_rebuild.Replay, lifecycle: roster_target.Lifecycle, visit: int, register: int) -> Probe:
    """Divert one post-guard instruction. Earlier visits execute that instruction and resume."""
    kernel, text = lifecycle.sections[:2]
    symbols = lifecycle.symbols
    react, = _calls(text, symbols["supervisor_failed"] + 8)
    fault = _calls(kernel, symbols["lifecycle_halt"] + 4)[-1]
    roster_supervisor._adapter(text, symbols | {"s_vos_join_react": react},
                               [g for g in lifecycle.grants if g["phase"] == "supervisor"])
    prologue = dialect.encode("cincoffsetimm", [2, 2, -16], 0).to_bytes(4, "little")
    index = text.data.find(prologue)
    hook = text.addr + index
    if (not symbols["supervisor_cap_12_permissions"] < hook < symbols["supervisor_publish"]
            or index % 4 or text.data.count(prologue, 0, symbols["supervisor_publish"] - text.addr) != 1
            or not 0 <= visit < len(_SEQUENCE) or register not in (10, 11)):
        raise ValueError("unexpected supervisor prologue or grant test")
    pad = text.addr + len(text.data) - 128
    split = ""
    if _SEQUENCE[visit] == 2:
        branch = "bgeu" if visit == 2 else "bltu"
        split = f"ld x6, {8 * _DEADLINE}(c11)\n    {branch} x5, x6, ordinary"
    program = asm.Assembler(f"""
.text
_start:
    ld x5, {8 * _NOW}(c11)
    beqz x5, ordinary
    ld x6, 0(c11)
    li x7, {_SEQUENCE[visit]}
    bne x6, x7, ordinary
    {split}
manifest_read:
    ld x5, 0(c10)
sequence_read:
    ld x6, 0(c11)
epoch_read:
    ld x7, {8 * _EPOCH}(c11)
    li x7, -1
mark_request:
    sd x7, 0(c12)
refusal:
    sd x7, 0(c{register})
ordinary:
    cincoffsetimm c2, c2, -16
    j resume
""", text_base=pad, externals={"resume": hook + 4})
    (code, _), _, _ = program.assemble()
    nop = dialect.encode("addi", [0, 0, 0], 0).to_bytes(4, "little")
    if len(code.data) > 128 or text.data[-128:] != nop * 32:
        raise ValueError("missing supervisor executable padding")
    patched = bytearray(text.data)
    patched[index:index + 4] = dialect.encode("cjal", [0, pad], hook).to_bytes(4, "little")
    patched[-128:len(text.data) - 128 + len(code.data)] = code.data
    offset = replay.layout.offsets[1]
    if replay.payload[offset:offset + len(text.data)] != text.data:
        raise ValueError("supervisor differs from retained payload")
    changes = [{"pc": text.addr + i, "offset": offset + i, "before": int.from_bytes(text.data[i:i + 4], "little"),
                "after": int.from_bytes(patched[i:i + 4], "little")}
               for i in range(0, len(text.data), 4) if text.data[i:i + 4] != patched[i:i + 4]]
    blob = replay.payload[:offset] + patched + replay.payload[offset + len(text.data):]
    return Probe(visit, register, blob, bytes(patched), program.symbols | {"fault": fault, "hook": hook}, changes)


def _fault(root: Path, register: int) -> tuple[int, int]:
    """Read the cause and register packing from the checked Sail declarations."""
    declarations = capcauses.emit(root)
    cause = block_authority._number(declarations, r"CAP_EXCEPTION = (\d+);", "CHERI cause")
    width = block_authority._number(declarations, r"CapExCodeWidth = (\d+);", "cause width")
    code = block_authority._number(declarations, r"CapEx_PermitStoreViolation\s*= \d+'b([01]+)", "store", 2)
    return cause, (register << width) | code


def _publication(words: tuple[int, ...], expected: list[int], prior: list[dict[str, int]]) -> dict[str, int]:
    now, deadline = words[_NOW], words[_DEADLINE]
    visit = len(prior)
    if (visit >= len(_SEQUENCE) or words[0] != _SEQUENCE[visit] or not now
            or (prior and now <= prior[-1]["now"])
            or (visit == 2 and (deadline <= now or deadline - now != expected[_DEADLINE] - expected[_NOW]))
            or (visit >= 3 and (now < deadline or deadline != prior[-1]["deadline"]))):
        raise ValueError("wrong acknowledgment visit or restart deadline")
    reference = expected.copy()
    reference[_NOW] = now
    if visit >= 2:
        reference[_DEADLINE] = deadline
    if list(words) != reference:
        raise ValueError("acknowledgment differs from the retained lifecycle")
    return {"sequence": words[0], "epoch": words[_EPOCH], "now": now, "deadline": deadline}


class Observer:
    """Check the dispatches in direct-entry order. The signed wrapper has a different timer origin."""

    def __init__(self, probe: Probe, lifecycle: roster_target.Lifecycle, plan: list[roster_grants.Site],
                 retained: dict[str, Any], fault: tuple[int, int], tohost: int,
                 stops: roster_stops.Observer | None = None) -> None:
        self.probe, self.symbols, self.retained = probe, lifecycle.symbols, retained
        self.fault, self.tohost = fault, tohost
        self.kernel, self.text, _, self.manifest = lifecycle.sections
        self.ack = self.symbols["acknowledgment"]
        self.data = bytearray(256)
        self.request = self.symbols["request"]
        self.publications: list[dict[str, int]] = []
        self.entries: list[int] = []
        self.timers: list[int] = []
        self.invalidated: list[int] = []
        self.save_writes: list[tuple[int, ...]] = []
        self.stages: list[tuple[int, int]] = []
        self.effects: dict[int, list[tuple[str, tuple[int, ...]]]] = {}
        self.last_write: dict[int, int] = {}
        self.faulted = False
        self.special = {probe.labels[k] for k in ("manifest_read", "sequence_read", "epoch_read",
                                                 "mark_request", "refusal", "fault")}
        self.special.update((self.symbols["lifecycle_fault_entry"], self.symbols["lifecycle_fail"],
                             self.symbols["lifecycle_halt"] - 4))
        last = retained["entries"][probe.visit + 1]
        self.grants = roster_grants.Observer([
            replace(site, after=-1, before=_LIMIT) for site in plan
            if site.holder == "supervisor restore" and site.role in ("c10", "c11") and site.before <= last
        ], stops)

    def _instruction(self, pc: int, order: int) -> None:
        if self.faulted and not self.kernel.addr <= pc < self.text.addr:
            raise ValueError("execution outside kernel after fault")
        if pc == self.text.addr:
            start = self.publications[-1]["order"] if self.publications else -1
            if (len(self.entries) != len(self.publications) or len(self.entries) != len(self.timers)
                    or len(self.grants.orders) < 4 or self.grants.orders[-4] <= start):
                raise ValueError("entry without fresh publication and grant restoration")
            self.entries.append(order)
        if pc in self.special:
            if pc in self.effects:
                raise ValueError("repeated diagnostic instruction")
            self.stages.append((pc, order))
            self.effects[pc] = []
        if pc == self.probe.labels["refusal"]:
            if [self.last_write.get(r) for r in (10, 11)] != self.grants.orders[-2:]:
                raise ValueError("grants changed after restore")
            self.faulted = True

    def _write(self, pc: int, order: int, fields: tuple[int, ...]) -> None:
        address, width, tag, value = fields
        if self.faulted and self.symbols["lifecycle_timer_entry"] <= pc < self.symbols["lifecycle_trap_scrub_end"]:
            self.save_writes.append((pc, order, *fields))
        if self.manifest.addr <= address < self.manifest.addr + len(self.manifest.data):
            raise ValueError("manifest modified")
        if self.ack <= address < self.ack + len(self.data):
            if (pc >= self.text.addr or self.faulted or tag
                    or (self.entries and len(self.timers) != len(self.publications) + 1)):
                raise ValueError("acknowledgment modified outside publication")
            offset = address - self.ack
            self.data[offset:offset + width] = value.to_bytes(width, "little")
            if pc == self.symbols["lifecycle_ack_publish"] + 4:
                index = len(self.publications)
                if (offset or width != 8 or index > self.probe.visit or len(self.timers) != index + 1
                        or len(self.entries) != index + 1):
                    raise ValueError("wrong kernel acknowledgment publication")
                reference = self.retained["acknowledgments"][index]["words"]
                row = _publication(struct.unpack("<32Q", self.data), reference, self.publications)
                self.publications.append(row | {"order": order})
        marker = self.probe.labels["mark_request"]
        if self.request <= address < self.request + 8 and marker in self.effects and pc != marker:
            if (self.probe.labels["fault"] not in self.effects or self.symbols["lifecycle_fail"] in self.effects
                    or width != 1 or tag or value):
                raise ValueError("unexpected request invalidation")
            self.invalidated.append(address - self.request)

    def feed(self, line: str) -> None:
        self.grants.feed(line)
        pc, order = self.grants.pc, self.grants.order
        if line.startswith("I "):
            self._instruction(pc, order)
            return
        if pc not in self.effects and not line.startswith(("W ", "T ", "X 10 ", "X 11 ")):
            return
        event = trace.parse_commit_line(line)
        if event is None:
            return
        kind, _, fields, _ = event
        if pc in self.effects:
            self.effects[pc].append((kind, fields))
        if kind == "W":
            self._write(pc, order, fields)
        if kind == "X":
            self.last_write[fields[0]] = order
        if kind == "T" and pc != self.probe.labels["refusal"]:
            if fields != (1, 7) or self.faulted or len(self.timers) + 1 != len(self.entries):
                raise ValueError("unexpected trap before or after permission check")
            self.timers.append(order)

    def finish(self) -> dict[str, Any]:
        rows = self.grants.finish()
        labels, s = self.probe.labels, self.symbols
        reads = [labels[name] for name in ("manifest_read", "sequence_read", "epoch_read")]
        failure = labels["refusal"]
        halt = s["lifecycle_halt"] - 4
        pcs = [*reads, labels["mark_request"], failure, s["lifecycle_fault_entry"], labels["fault"],
               s["lifecycle_fail"], halt]
        if ([pc for pc, _ in self.stages] != pcs or len(self.publications) != self.probe.visit + 1
                or len(self.entries) != len(self.publications) + 1 or len(self.timers) != len(self.publications)
                or self.stages[0][1] <= self.entries[-1] or self.stages[4][1] != self.stages[0][1] + 5):
            raise ValueError("incomplete read, fault or cleanup path")
        ack = self.publications[-1]
        values = ((self.manifest.addr, int.from_bytes(self.manifest.data[:8], "little")),
                  (self.ack, ack["sequence"]), (self.ack + 8 * _EPOCH, ack["epoch"]))
        for reg, (pc, (address, value)) in enumerate(zip(reads, values, strict=True), 5):
            if self.effects[pc] != [("R", (address, 8, 0, value)), ("X", (reg, 0, value))]:
                raise ValueError("incorrect supervisor grant read")
        cause, mtval = self.fault
        trap = self.effects[failure]
        if (len(trap) != 6 or trap[0][0] != "S" or trap[0][1][:2] != (dialect.SCRS["mepcc"], 1)
                or trap[1][0] != "C" or trap[1][1][0] != dialect.CSRS["mstatus"]
                or trap[2:] != [("C", (dialect.CSRS["mcause"], cause)), ("C", (dialect.CSRS["mtval"], mtval)),
                               ("C", (dialect.CSRS["mepc"], failure)), ("T", (0, cause))]):
            raise ValueError(f"wrong store permission fault: {trap}")
        if (self.effects[labels["mark_request"]] != [("W", (self.request, 8, 0, asm.MASK64))]
                or self.invalidated != list(range(8)) or self.effects[halt] != [("W", (self.tohost, 8, 0, 21))]):
            raise ValueError("incomplete kernel request invalidation or failure report")
        return {"grant": f"c{self.probe.register}", "publication": ack, "entered": self.entries[-1],
                "restored": rows[-4:], "reads": [{"pc": pc, "address": addr, "value": val}
                                                for pc, (addr, val) in zip(reads, values, strict=True)],
                "store_pc": failure, "cause": cause, "mtval": mtval, "request_cleared": True,
                "fault_handler": labels["fault"], "htif_exit": 10, "changes": self.probe.changes}


def _result(result: boot.Observation, visit: int) -> None:
    projection = result.projection
    events = ["ENTER kernel", *(["ENTER supervisor", "TRAP"] * (visit + 2)),
              "HTIF 0 8 0000000000000015", "EXIT 10"]
    # The [emulator](../../model/c_emulator/riscv_sim.cpp) reports guest exit 10 via HTIF and exits with EXIT_FAILURE.
    if (result.timed_out or result.returncode != 1 or result.console or projection.console
            or projection.trace_finding is not None or projection.instruction_findings
            or projection.htif_exit != 10 or boot.verdict_code(projection.verdict) != 10
            or projection.events != events):
        raise ValueError(f"unexpected supervisor result: process {result.returncode}, {projection.events}, "
                         f"{projection.verdict}, {projection.trace_finding}, {projection.instruction_findings}")


@dataclass(frozen=True)
class _StopInputs:
    cases: list[dict[str, Any]]
    grants: list[dict[str, Any]]
    plane: dict[str, Any]


class FaultStops(roster_stops.Schedule):
    """Check [both sides of a refused store](../../docs/implementation/contracts/supervisor-fault-stops.md#acceptance)."""

    def __init__(self, report: dict[str, Any], lifecycle: roster_target.Lifecycle,
                 grants: list[dict[str, Any]], plane: dict[str, Any], probe: Probe, case: dict[str, Any]) -> None:
        super().__init__(report, lifecycle, grants, plane)
        self.case = case
        if (case["grant"] != f"c{probe.register}" or case["store_pc"] != probe.labels["refusal"]
                or case["image_sha256"] != receipts.digest_bytes(probe.blob)):
            raise ValueError("different ordinary permission image")
        # No guard branches on the chosen visit. The displaced prologue
        # jumps into the padding and skips the ordinary return path.
        start = lifecycle.sections[1].addr
        pad = probe.labels["_start"]
        refusal = probe.labels["refusal"]
        order = case["entered"] + (probe.labels["hook"] - start) // 4 + 1 + (refusal - pad) // 4
        handler = self.symbols["lifecycle_timer_entry"]
        saved = self.symbols["lifecycle_trap_save_end"]
        scrubbed = self.symbols["lifecycle_trap_scrub_end"]
        self.frame = self.symbols["saved_clear"]
        # Bind the save and scrub to the [kernel emitter](kernel_effects.py#emit_save)
        # and locate each store before interpreting the trace.
        offset = self.frame - (self.private & roster_stops._ADDRESS)
        assembly = (".text\n_start:\n" + kernel_effects.emit_save("lifecycle_trap", offset)
                    + kernel_effects.emit_scrub("lifecycle_trap"))
        program = asm.Assembler(assembly, text_base=handler)
        (code, _), _, _ = program.assemble()
        kernel = lifecycle.sections[0]
        if (program.symbols["lifecycle_trap_save_end"] != saved or program.symbols["lifecycle_trap_scrub_end"] != scrubbed
                or kernel.data[handler - kernel.addr:scrubbed - kernel.addr] != code.data):
            raise ValueError("different installed trap prologue")
        sites = encoding_sites.inspect_text(bytes(code.data), handler, {})
        self.saves = [(pc, order + 1 + (pc - handler) // 4) for pc, (op, _) in sites.items() if op == "sc"]
        self.stops = {order: roster_stops.Stop("store", refusal),
                      order + 1: roster_stops.Stop("handler", handler),
                      order + 1 + (saved - handler) // 4: roster_stops.Stop("saved", saved),
                      order + 1 + (scrubbed - handler) // 4: roster_stops.Stop("scrubbed", scrubbed)}
        # A direct jump updates the integer PC. Reading PCC at the ninth
        # guard instruction instead yields a copy with that instruction's cursor.
        self.fault_pc = (self.entry & ~roster_stops._ADDRESS) | refusal
        self.mask = self.mask if probe.visit >= 2 else 0
        self.live = {i: self.grants[f"c{i}"] for i in (2, 10, 11, 12)}
        self.live[20] = self.entry + 32
        self.values = (case["reads"][0]["value"], case["publication"]["sequence"], asm.MASK64)
        self.before: roster_stops.State | None = None

    def finish(self, result: dict[str, Any], writes: list[tuple[int, ...]]) -> None:
        if result != self.case:
            raise ValueError("supervisor observations differ from ordinary execution")
        if self.before is None:
            raise ValueError("missing initial supervisor state")
        words = (*self.before.registers[:32], (1, self.fault_pc))
        expected = [(pc, order, self.frame + i * kernel_restore.SLOT_BYTES, kernel_restore.SLOT_BYTES, tag, bits)
                    for i, ((pc, order), (tag, bits)) in enumerate(zip(self.saves, words, strict=True))]
        if writes != expected:
            raise ValueError("wrong saved supervisor stores")

    @override
    def check(self, state: roster_stops.State, interrupted: roster_stops.State | None = None) -> None:
        stop = self.stops.get(state.order)
        if stop is None or stop.pc != state.pc:
            raise ValueError("wrong permission stop")
        if len(state.bitmap) != self.words or any(
                value != (self.mask if i == self.word else 0) for i, value in enumerate(state.bitmap)):
            raise ValueError("wrong permission bitmap")
        before = stop.label == "store"
        pcc = self.entry if before else self.handler
        mepcc = self.grants["mepcc"] if before else self.fault_pc
        regs = state.registers
        if regs[32:] != ((1, pcc), (1, pcc), (1, self.handler), (1, self.private), (1, mepcc)):
            raise ValueError(f"wrong {stop.label} trap authority {regs[32:]} vs {pcc}, {mepcc}")
        if stop.label in ("saved", "scrubbed"):
            if self.before is None:
                raise ValueError("missing initial supervisor state")
            initial = self.before.registers
            expected = (*initial[:30], (1, self.fault_pc)) if stop.label == "saved" else ((0, 0),) * 31
            if regs[:32] != (*expected, (1, self.private)):
                raise ValueError(f"wrong {stop.label} general registers")
            tags = {self.frame + i * kernel_restore.SLOT_BYTES: bits
                    for i, bits in (self.live | {32: self.fault_pc}).items()}
            if state.tagged != self.before.tagged | tags:
                raise ValueError(f"wrong {stop.label} tagged frame")
            return
        live = {i: bits for i, (tag, bits) in enumerate(regs[:32]) if tag}
        if live != self.live or regs[5:8] != tuple((0, value) for value in self.values):
            raise ValueError(f"wrong permission grants or operands {live} vs {self.live}")
        if before:
            if any(self.frame <= a < self.frame + kernel_restore.CONTEXT_BYTES for a in state.tagged):
                raise ValueError("live tag in supervisor save area before fault")
            self.before = state
        elif (self.before is None or regs[:32] != self.before.registers[:32]
              or state.tagged != self.before.tagged or state.bitmap != self.before.bitmap):
            raise ValueError("changed general register, tagged RAM or bitmap across refused store")


def ordinary(root: Path, inputs: dict[Path, bytes]) -> dict[str, Any]:
    record, _ = composition_copy._retained_report(
        root, inputs, "docs/implementation/retained-evidence/q49b-supervisor-20261231/report.json", _ORDINARY)
    return record


def run(root: Path, lane: Path, build: Path, build_source: Path | None, *,
        authority_stops: bool = False) -> dict[str, Any]:
    simulator = build.resolve() / "build" / simulator_build.ARTIFACT
    receipt = build.resolve() / "simulator-build.json"
    identity = shared_simulator.read(root, simulator, receipt, build_source)
    inputs: dict[Path, bytes] = {}
    sources = receipts.inputs(root, *roster_target._INPUTS, *capcauses.OWNERS)
    replay = roster_rebuild._replay(root, inputs)
    lifecycle = roster_grants._lifecycle(root, replay)
    inventory = roster_grants._inventory(root, inputs, replay, lifecycle)
    plan = roster_grants._plan(replay.report, inventory, lifecycle.symbols)
    retained = replay.report["observations"]["lifecycle"]
    layout = replay.layout
    kernel, text = lifecycle.sections[:2]
    entries = {kernel.addr: "kernel", text.addr: "supervisor"}
    profile = jsonc.load(root / boot_handoff.MAIN_CONFIG)
    if not isinstance(profile, dict) or not isinstance(platform := profile.get("platform"), dict):
        raise TypeError("missing simulator platform")
    platform["instructions_per_tick"] = 1
    config = composer.canonical_bytes(profile)
    if (receipts.digest_bytes(config) != replay.report["configuration_sha256"] or layout.entry != kernel.addr
            or [row["words"][0] for row in retained["acknowledgments"]] != list(_SEQUENCE)):
        raise ValueError("different simulator profile, kernel entry or lifecycle")
    cases = []
    snapshots = []
    prior = None
    if authority_stops:
        from vos import capability_reachability_retirement as retirement

        baseline = ordinary(root, inputs)
        grants = retirement.read_grants(root, inputs, replay, plan)["observations"]
        plane = platform["revocation"]
        if not isinstance(plane, dict):
            raise ValueError("missing revocation plane")
        prior = _StopInputs(baseline["cases"], grants, plane)
    lane.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="supervisor-grants-", dir=lane) as temporary:
        for visit in range(len(_SEQUENCE)):
            for register in (10, 11):
                work = Path(temporary) / f"{visit}-{register}"
                work.mkdir()
                probe = variant(replay, lifecycle, visit, register)
                executable = image.ExecutableImage(((kernel.addr, kernel.data), (text.addr, probe.code)))
                stops = None
                schedule = None
                if prior is not None:
                    schedule = FaultStops(replay.report, lifecycle, prior.grants, prior.plane, probe,
                                          prior.cases[len(cases)])
                    stops = roster_stops.Observer(schedule)
                observer = Observer(probe, lifecycle, plan, retained, _fault(root, register), layout.tohost, stops)
                profile_path, payload, console = work / "config.json", work / "probe.elf", work / "console.log"
                profile_path.write_bytes(config)
                payload.write_bytes(probe.blob)
                if profile_path.read_bytes() != config or payload.read_bytes() != probe.blob:
                    raise ValueError("supervisor inputs changed before execution")
                command = [str(simulator), "--config", str(profile_path), "--trace-commit",
                           "--terminal-log", str(console), "--inst-limit", str(_LIMIT),
                           *(stops.arguments(work) if stops else ()), str(payload)]
                result = boot.boot_image(command, console, entries, layout.tohost, 180, work / "trace.log",
                                         cwd=work, image_word=executable.word, strict_trace=True)
                _result(result, visit)
                with (work / "trace.log").open(encoding="utf-8") as lines:
                    projected = boot.project(boot._observe(lines, observer.feed), entries, layout.tohost,
                                             image_word=executable.word, strict_trace=True)
                if (profile_path.read_bytes() != config or payload.read_bytes() != probe.blob
                        or projected != result.projection):
                    raise ValueError("diagnostic inputs or trace changed during execution")
                cases.append(observer.finish() | boot.expected_block(result, receipts.digest_bytes(probe.blob)))
                if stops and schedule:
                    states = stops.finish(work)
                    schedule.finish(cases[-1], observer.save_writes)
                    snapshots.append({"states": states, "save_writes": observer.save_writes})
    composition_copy._stable(inputs)
    if sources != receipts.inputs(root, *roster_target._INPUTS, *capcauses.OWNERS) or identity != shared_simulator.read(
            root, simulator, receipt, build_source):
        raise ValueError("supervisor diagnostic inputs changed")
    return {**({"authority_stops": snapshots, "ordinary_manifest_sha256": _ORDINARY} if authority_stops else {}),
            "schema_version": 1, "scope": "read-only supervisor grants at direct kernel entry",
            "inputs_sha256": receipts.digest_bytes(composer.canonical_bytes(sources)),
            "capture_manifest_sha256": roster_rebuild._CAPTURE_MANIFEST,
            "target_manifest_sha256": roster_rebuild._TARGET_MANIFEST,
            "payload_sha256": receipts.digest_bytes(replay.payload),
            "configuration_sha256": receipts.digest_bytes(config), "kernel_sha256": receipts.digest_bytes(kernel.data),
            "simulator_sha256": receipts.digest(simulator), "simulator_build_sha256": receipts.digest(receipt),
            "entry": kernel.addr, "tohost": layout.tohost, "cases": cases,
            "signed": False, "complete_authority": False, "production_admission": False}
