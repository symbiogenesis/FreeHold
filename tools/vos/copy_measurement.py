# SPDX-License-Identifier: Apache-2.0
"""Run matched [scalar copy workloads](../../docs/implementation/contracts/roster-measurement.md#scalar-executable-observations)."""

import gzip
import tempfile
from collections import deque
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from vos import (
    asm,
    assembly_sources,
    boot_handoff,
    compiler_diff,
    composition_copy,
    copy_activation,
    copy_notification,
    copy_package,
    copy_replay,
    copy_sweep,
    copy_target,
    fixed_composition,
    image,
    package_artifacts,
    python_dependencies,
    ring,
    ring_measurement,
    ring_trace,
    simulator_build,
)
from vos.atomic import atomic_path
from vos.receipts import digest, digest_bytes, file_digests

# The scalar workload charges one visit and reserves the whole declared
# operation cost. Both are abstract debits, independent of CLINT readings.
_OVERHEAD = 1


@dataclass(frozen=True)
class Visit:
    policy: int
    offered: int
    offset: int
    count: int


def schedule(world: ring.World, *, wrap: bool) -> list[Visit]:
    """Repeat the exact arrivals under both policies, then optionally fill a whole index cycle."""
    bounds = world["ring"]
    batch, capacity, span = bounds["max_batch_size"], bounds["capacity"], bounds["index_span"]
    if not 1 < batch <= capacity < span <= 256 or span % capacity or bounds["index_width_bytes"] != 1:
        raise ValueError("expected distinct scalar policies and an integral number of full queues")
    result = []
    for policy in (1, batch):
        result.append(Visit(policy, 0, 0, 0))
        sizes = sorted({1, batch - 1, batch})
        if wrap and policy == batch:
            sizes.extend([capacity] * (span // capacity))
        for size in sizes:
            result.extend(Visit(policy, size, start, min(policy, size - start))
                          for start in range(0, size, policy))
    return result


def _costs(world: ring.World) -> list[dict[str, int]]:
    records = ring_measurement._records(world)
    if list(records)[:2] != ["read_extent", "write_extent"]:
        raise ValueError("the two scalar operation ordinals changed")
    return [{field: record[field] for field in ring_measurement.COST_FIELDS}
            for record in list(records.values())[:2]]


def _caller(visits: list[Visit], world: ring.World, sweep: copy_sweep.Sweep, send: int) -> str:
    """Use the same executable adapters for both policies and all empty, partial and full queues."""
    limits = world["ring"]
    costs = _costs(world)
    lines = [".text", "main:", "cincoffsetimm c2, c2, -16", "sc c1, 0(c2)"]

    def pointer(reg: int, address: str | int, width: int, mask: int = 6) -> None:
        lines.extend([f"li x31, {address}", f"csetaddr c{reg}, c4, x31", f"li x31, {width}",
                      f"csetbounds c{reg}, c{reg}, x31", f"li x31, {mask}", f"candperm c{reg}, c{reg}, x31"])

    def expect(reg: int, value: int) -> None:
        label = f"checked_{len(lines)}"
        lines.extend([f"li x7, {value}", f"beq x{reg}, x7, {label}", "j failed", f"{label}:"])

    def call(name: str, expected: int = 1) -> None:
        lines.extend([f"la c5, vos_copy_{name}", "cjalr c1, c5, 0"])
        expect(10, expected)

    def queued() -> None:
        pointer(10, "queue", copy_target.RING_BYTES)

    def debit(amount: int) -> None:
        ok = f"affordable_{len(lines)}"
        lines.extend(["ld x6, 0(c5)", f"li x7, {amount}", f"bgeu x6, x7, {ok}", "j failed",
                      f"{ok}:", "sub x6, x6, x7", "sd x6, 0(c5)"])

    queued()
    lines.append(f"li x11, {limits['session_generation']}")
    call("init_generation")
    for visit in visits:
        if visit.offered and not visit.offset:
            queued()
            call("prepare_sleep")
            for index in range(visit.offered + int(visit.offered == limits["capacity"])):
                queued()
                lines.extend([f"li x11, {limits['session_generation']}", f"li x12, {index + 1}",
                              f"li x13, {index % 2}"])
                pointer(14, f"source_{index}" if index else copy_sweep.GRANT, 1, 2)
                lines.extend(["li x15, 1", "li x16, 1"])
                pointer(17, "signal", 4)
                if index == visit.offered:
                    call("submit", 0)
                    continue
                call("submit")
                pointer(5, "signal", 4, 2)
                lines.append("lwu x12, 0(c5)")
                pointer(10, send, 8)
                lines.append("li x11, 1")
                call("notify")
        lines.append("call begin_visit")
        pointer(5, "balance", 8)
        lines.extend([f"li x6, {limits['slot_budget']}", "sd x6, 0(c5)"])
        debit(_OVERHEAD)
        for index in range(visit.offset, visit.offset + max(1, visit.count)):
            if visit.count:
                pointer(5, "balance", 8)
                for amount in costs[index % 2].values():
                    debit(amount)
            queued()
            pointer(11, "delivered", 1)
            lines.append("li x12, 1")
            pointer(13, "length", 8)
            pointer(14, "request", 4)
            call("take", int(visit.count > 0))
            if visit.count:
                for name, width, op, value in (("delivered", 1, "lbu", index + 1),
                                                ("request", 4, "lwu", index + 1), ("length", 8, "ld", 1)):
                    pointer(5, name, width, 2)
                    lines.append(f"{op} x6, 0(c5)")
                    expect(6, value)
        lines.append("call end_visit")
    lines.extend(copy_sweep.code(sweep))
    lines.extend(["li x10, 0", "j finish", "failed:", "li x10, 1", "finish:", "lc c1, 0(c2)",
                  "cincoffsetimm c2, c2, 16", "ret"])
    for label in ("begin", "end"):
        lines.append(f"{label}_visit:")
        pointer(5, sweep.clock, 8, 2)
        lines.extend([f"{label}_clock:", "ld x6, 0(c5)", "ret"])
    lines.extend([".data", f".balign {copy_target.RING_BYTES}", "queue:", f".space {copy_target.RING_BYTES}"])
    for name in ("delivered", "signal", "length", "request", "balance"):
        lines.extend([f"{name}:", ".dword 0"])
    for index in range(1, limits["capacity"] + 1):
        lines.extend([f"source_{index}:", f".dword {index + 1}"])
    lines.extend([".balign 64", "saved_grants:", ".space 128"])
    return compiler_diff.compose("\n".join(lines) + "\n")


def assemble(root: Path, stream: bytes, base: int, visits: list[Visit], world: ring.World,
             selected: copy_replay._Product) -> tuple[bytes, dict[str, Any], dict[str, int]]:
    """Require the whole translated service and all public entry offsets to match the qualification."""
    target = base + copy_activation.SERVICE_OFFSET
    service = asm.Assembler(compiler_diff.normalize(stream.decode()), "measured service", text_base=target)
    (text, data), _, _ = service.assemble()
    addresses = service.symbols
    exports = {name: target + offset for name, offset in selected.offsets.items()}
    if (bytes(text.data) != selected.body or data.data
            or any(addresses[name] != address for name, address in exports.items())):
        raise ValueError("measured copy body or public entry differs at placement")
    send, _, _ = copy_notification.layout(root)
    clock = boot_handoff.timer_windows(root)[1]
    sweep = copy_sweep.parameters(root, clock)
    caller = asm.Assembler(_caller(visits, world, sweep, send), "measured client", text_base=base,
                           data_base=base + copy_activation.DATA_OFFSET, externals=exports)
    sections, symbols, entry = caller.assemble()
    if entry != base:
        raise ValueError("unexpected measured caller entry")
    service_code = image.FixedSection(".service", target, copy_activation.padded(selected.body, target),
                                      executable=True)
    grant = image.FixedSection(".grant", copy_sweep.GRANT, (1).to_bytes(8, "little"), writable=True)
    elf = image.elf_bytes([*sections, service_code, grant], symbols, entry)
    image.read_fixed_loads(elf)
    sites = caller.symbols
    submit, take = addresses["vos_copy_submit"], addresses["vos_copy_take"]
    # The [scalar adapter](../../components/copy-service/src/atomic_target.s)
    # spills generation, request, operation and length before head publication.
    layout = {
        "ring_base": sites["queue"], "send_address": send, "notification_identity": 1,
        "tohost": sites["tohost"], "initialize": [addresses["vos_copy_init_generation"],
                                                 addresses["vos_copy_init_refuse"]],
        "submit": [submit, addresses["vos_copy_submit_return"]],
        "submit_stores": [submit + offset for offset in (24, 28, 32, 44)],
        "submit_head_store": submit + 100,
        "take": [take, addresses["vos_copy_take_return"]], "take_index_loads": [take + 24, take + 28],
        "take_snapshot": [addresses["vos_copy_take_snapshot"], addresses["vos_copy_target_ring_bytes"]],
        "length_output": sites["length"], "request_output": sites["request"],
        "drain_checkpoint": sites["end_clock"], "drain_clock_address": clock,
    }
    return elf, layout, {**copy_sweep.coordinates(sites, sweep),
                         **{key: sites[key] for key in ("begin_clock", "balance", "signal", "delivered")}}


class _Effects:
    """Keep only caller accounting words and delivery evidence from the single trace pass."""

    def __init__(self, layout: ring_trace.CopyRingLayout, sites: dict[str, int]) -> None:
        self.sites = sites
        self.rows: deque[tuple[int, str, int]] = deque()
        if layout.submit_sites is None or layout.drain_clock_address is None:
            raise ValueError("missing timed submission sites")
        self.fields = {sites["balance"]: ("balance", 8), sites["signal"]: ("signal", 4),
                       sites["delivered"]: ("delivered", 1), layout.drain_clock_address: ("clock", 8)}
        self.request_site = layout.submit_sites.argument_stores[1]
        self.end_site = layout.drain_checkpoint
        self.sweep = copy_sweep.Observer(sites, layout.drain_clock_address)

    def record(self, order: int, pc: int, kind: str, fields: tuple[int, ...]) -> None:
        if self.sweep.record(order, pc, kind, fields) or kind not in ("R", "W"):
            return
        address, width, tag, value = fields
        if pc == self.request_site and kind == "W":
            self.rows.append((order, "request", value))
        for base, (name, size) in self.fields.items():
            if address >= base + size or address + width <= base:
                continue
            if address != base or width != size or tag:
                raise ValueError(f"invalid measured {name} access")
            if name == "clock":
                if kind != "R" or pc not in (self.sites["begin_clock"], self.end_site):
                    raise ValueError("unexpected measurement clock access")
                event = "end" if pc == self.end_site else "begin"
            else:
                event = kind + name
            self.rows.append((order, event, value))

    def read(self, name: str, expected: int | None = None) -> tuple[int, int]:
        if not self.rows:
            raise ValueError(f"missing {name} evidence")
        order, actual, value = self.rows.popleft()
        if actual != name or (expected is not None and expected != value):
            raise ValueError(f"expected {name} {expected}, observed {actual} {value} at {order}")
        return order, value

    def debit(self, budget: int, amount: int, after: int) -> tuple[int, int]:
        read, _ = self.read("Rbalance", budget)
        written, value = self.read("Wbalance")
        if not after < read < written or value > budget or budget - value != amount:
            raise ValueError("target debit differs from the declared reservation")
        return written, value


def measure(elf: bytes, log: bytes | Path, expected: ring_trace.CopyRingInputs,
            sites: dict[str, int], visits: list[Visit], world: ring.World) -> dict[str, Any]:
    """Check the executable debits and payloads against each particular submission and take."""
    effects = _Effects(expected.layout, sites)
    observation = ring_trace.observe_bound_copy_ring(elf, log, expected, effect=effects.record)
    costs = _costs(world)
    arrivals = iter(observation.submissions)
    inputs = iter(effects.sweep.inputs)
    pending: deque[tuple[ring_trace.SubmittedRequest, int]] = deque()
    charges: list[Any] = []
    intervals = []
    previous = last = -1
    for visit, drain in zip(visits, observation.drains, strict=True):
        sends = iter(drain.notification_orders)
        if visit.offered and not visit.offset:
            for i in range(visit.offered):
                start, _ = effects.read("request", i + 1)
                submission = next(arrivals, None)
                if (submission is None or not last < start < submission.publication_order
                        or (submission.request, submission.operation, submission.payload_bytes) != (i + 1, i % 2, 1)):
                    raise ValueError("measured submission differs from offered workload")
                if not i and not start < next(inputs, -1) < submission.publication_order:
                    raise ValueError("first submission did not read the revocable grant")
                signal, hint = effects.read("Wsignal", int(i == 0))
                last, _ = effects.read("Rsignal", hint)
                if not submission.publication_order < signal < last:
                    raise ValueError("copy notification decision does not follow its publication")
                if hint:
                    sent = next(sends, -1)
                    if sent <= last:
                        raise ValueError("missing or early copy notification store")
                    last = sent
                pending.append((submission, hint))
            if visit.offered == world["ring"]["capacity"]:
                refused, _ = effects.read("request", visit.offered + 1)
                if refused <= last:
                    raise ValueError("full-queue refusal preceded the last accepted submission")
                last = refused
        begin, tick = effects.read("begin")
        if (next(sends, None) is not None or begin <= last or tick <= previous
                or drain.queue_high_water != len(pending) or len(drain.takes) != max(1, visit.count)):
            raise ValueError("measured queue, hints or visit boundary differ from the schedule")
        budget = world["ring"]["slot_budget"]
        reset, _ = effects.read("Wbalance", budget)
        if reset <= begin:
            raise ValueError("visit budget initialized outside the measurement interval")
        last, budget = effects.debit(budget, _OVERHEAD, reset)
        requests = []
        for take in drain.takes:
            if not visit.count:
                if not take.empty or take.completion is not None or last >= take.entry_order:
                    raise ValueError("expected one charged empty drain")
                last = take.epilogue_order
                continue
            if not pending:
                raise ValueError("take has no offered request")
            submission, hint = pending.popleft()
            if take.completion is None or take.completion.submission != submission:
                raise ValueError("wrong request at measured take")
            record = costs[submission.operation]
            for amount in record.values():
                last, budget = effects.debit(budget, amount, last)
            delivery, _ = effects.read("Wdelivered", submission.request)
            checked, _ = effects.read("Rdelivered", submission.request)
            if not last < take.entry_order < delivery < take.epilogue_order < checked < drain.trace_order:
                raise ValueError("payload or debit falls outside its measured take")
            requests.append({"publication_order": submission.publication_order, **record,
                             "segment_count": 1, "notifications": hint})
            last = checked
        end, previous = effects.read("end", drain.clock_tick)
        if end != drain.trace_order or end <= last or previous <= tick:
            raise ValueError("invalid measured visit duration")
        last = end
        charges.append({"trace_order": end, "activation_overhead_cost": _OVERHEAD, "requests": requests})
        intervals.append({**asdict(visit), "begin_tick": tick, "end_tick": previous,
                          "elapsed_ticks": previous - tick, "remaining_budget": budget})
    if pending or effects.rows or next(arrivals, None) is not None or next(inputs, None) is not None:
        raise ValueError("extra measurement effects or outstanding requests")
    activations = ring_measurement.project_activations(observation, charges, world)
    records = ring_measurement._records(world)
    findings: list[str] = []
    for index, (interval, row) in enumerate(zip(intervals, activations, strict=True)):
        checked_row = ring_measurement._activation(row, world, records, f"visit {index}", findings)
        if (checked_row.batch_size > interval["policy"]
                or checked_row.remaining_budget != interval["remaining_budget"]):
            raise ValueError("target balance or batch differs from the ring analyzer")
    if findings:
        raise ValueError(", ".join(findings))
    reclamation = effects.sweep.report(last, previous, observation.terminal_order)
    return {"visits": intervals, "activations": activations, "charges": charges, "reclamation": reclamation,
            "trace_sha256": observation.normalized_trace_sha256, "terminal_order": observation.terminal_order}


def run(root: Path, lane: Path, build: Path, compiler: Path, output: str) -> dict[str, object]:
    """Lower once, run each placement once and publish a report only after both traces agree."""
    root = root.resolve()
    if not build.is_absolute() or not build.resolve().is_relative_to(lane.resolve()):
        raise ValueError("use an absolute focused simulator build in this lane")
    build = build.resolve()
    simulator = build / "build" / simulator_build.ARTIFACT
    receipt = build / "simulator-build.json"
    snapshots: dict[Path, bytes] = {}
    build_sha = digest_bytes(composition_copy._capture(snapshots, receipt))
    evidence = simulator_build.read(root, simulator, receipt)
    executable = digest(simulator)
    selected = copy_replay._load(root, snapshots)
    declaration = composition_copy._capture(snapshots, root / ring.DECLARATION)
    world = ring_measurement._read_declaration(root, declaration)["worlds"][0]
    if world["world"] != "ring_reference":
        raise ValueError("expected the scalar reference world")
    sources = (*python_dependencies.sources(root, ("tools/vos/cli/boot.py",)), *assembly_sources.PACKAGE_DATA)
    helpers = file_digests(root, sources)
    destination = fixed_composition.store_path(root, output)
    destination.mkdir(parents=True)
    selected = copy_replay._lower(root, lane, output, compiler, selected, snapshots)
    record = selected.record
    for name, sha in record["source_record"]["sources"].items():
        composition_copy._capture(snapshots, root / name, sha)
    stream = composition_copy._capture(snapshots, destination / "lowering" / copy_package.TARGET_STREAM,
                                       record["target_record"]["assembly_sha256"])
    profile = root / "model/config/verifiedos.json"
    results: dict[str, Any] = {}
    published: dict[str, str] = {}

    def save(name: str, data: bytes) -> None:
        with atomic_path(destination / name) as pending:
            pending.write_bytes(data)
        published[name] = digest_bytes(data)

    save("package.s.gz", gzip.compress(stream, mtime=0))
    with tempfile.TemporaryDirectory(prefix="ring-measurement-", dir=lane) as temporary:
        for name in ("lower", "upper"):
            base = record["layouts"][name]["entry"]
            visits = schedule(world, wrap=name == "upper")
            elf, layout, sites = assemble(root, stream, base, visits, world, selected)
            path = Path(temporary) / f"{name}.elf"
            path.write_bytes(elf)
            result = copy_target.execute_with_details(simulator, profile, path, 120)
            log = path.with_suffix(".log")
            if (result["verdict"] != "pass" or result["code"] != 0 or result["trap_causes"]
                    or path.read_bytes() != elf):
                raise ValueError(f"{name} copy measurement failed: {result['detail']}")
            expected = ring_trace.CopyRingInputs(digest_bytes(elf), str(result["raw_log_sha256"]),
                                                  ring_measurement._scalar_layout(layout),
                                                  selected.config.capacity, selected.config.span)
            checked = measure(elf, log, expected, sites, visits, world)
            if checked["trace_sha256"] != result["trace_sha256"]:
                raise ValueError("copy measurement trace digest mismatch")
            if name == "upper":
                for field in ("visits", "activations", "charges"):
                    first = results["lower"][field]
                    if first != checked[field][:len(first)]:
                        raise ValueError(f"translated {field} differ for the matched workload")
            identity = {"schema_version": 1, "elf_sha256": expected.elf_sha256,
                        "raw_trace_sha256": expected.raw_trace_sha256, "declaration_sha256": digest_bytes(declaration)}
            charges = package_artifacts.canonical({**identity, "cost_unit": "declaration_units",
                                                   "activations": checked["charges"]})
            descriptor = {**identity, "layout": layout, "charge_evidence_sha256": digest_bytes(charges),
                          "ring_id": "scalar-copy"}
            results[name] = {**checked, **descriptor, "sites": sites, "htif_exit": result["code"]}
            save(f"{name}.json", package_artifacts.canonical(descriptor))
            save(f"{name}.charges.json", charges)
            save(f"{name}.elf.gz", gzip.compress(elf, mtime=0))
            raw = log.read_bytes()
            if digest_bytes(raw) != expected.raw_trace_sha256:
                raise ValueError("copy trace changed before export")
            save(f"{name}.log.gz", gzip.compress(raw, compresslevel=3, mtime=0))
    report = package_artifacts.canonical({
        "schema_version": 1, "scope": "standalone scalar copy visits", "milestone_acceptance": "open",
        "production_admission": False, "full_roster": False, "simulator_sha256": executable,
        "simulator_build_sha256": build_sha, "profile_sha256": digest_bytes(snapshots[profile]),
        "source_record_sha256": record["target_record"]["source_record_sha256"],
        "assembly_sha256": digest_bytes(stream), "service_sha256": digest_bytes(selected.body),
        "compiler_qualification": record["compiler_qualification"], "handoff": selected.reference,
        "sources": helpers, "files": published, "results": results})
    with atomic_path(destination / "report.json") as pending:
        pending.write_bytes(report)
        if (simulator_build.read(root, simulator, receipt) != evidence or digest(simulator) != executable
                or file_digests(root, sources) != helpers or file_digests(destination, published) != published
                or fixed_composition.store_path(root, output) != destination or pending.read_bytes() != report):
            raise ValueError("copy measurement inputs or outputs changed")
        composition_copy._stable(snapshots)
    return {"output": output, "report_sha256": digest_bytes(report), "milestone_acceptance": "open",
            "visits": {name: len(result["visits"]) for name, result in results.items()}}
