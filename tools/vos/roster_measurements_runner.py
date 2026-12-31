# SPDX-License-Identifier: Apache-2.0
"""Replay [timed visits and reclamation](../../docs/implementation/contracts/roster-measurement.md#timed-copy-visits-and-reclamation)
through both finite-capture analyzers, using one trace pass per placement.
"""

import gzip
import io
import shutil
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final

from vos import (
    assembly_sources,
    composition_copy,
    copy_activation,
    copy_measurement,
    copy_replay,
    copy_slots,
    copy_visit_replay,
    copy_work,
    python_dependencies,
    ring,
    ring_measurement,
    ring_trace,
)
from vos.package_artifacts import canonical
from vos.receipts import digest_bytes, file_digests
from vos.roster_measurement import join_allocation

ARCHIVE: Final = "docs/implementation/retained-evidence/m72-m73-copy-visits-20261224"
_MANIFEST: Final = "a2bf6f643fccd315cc889cb31bbd7ac44c8bc8850c38b88ffe59a4412fd09ea4"
# The revision retaining both standalone images. Full roster acceptance remains open.
_REVISION: Final = "3bd789d80941903ab09df17655750f01550ed66b"


@dataclass(frozen=True)
class Trial:
    """Caller-selected comparison bounds for one isolated workload period."""

    sweep_budget_ticks: int
    quarantine_capacity_bytes: int
    response_budget_ticks: int | None = None

    def __post_init__(self) -> None:
        limits = (self.sweep_budget_ticks, self.quarantine_capacity_bytes)
        if (any(type(n) is not int or n <= 0 for n in limits)
                or (self.response_budget_ticks is not None
                    and (type(self.response_budget_ticks) is not int or self.response_budget_ticks <= 0))):
            raise ValueError("trial limits must be positive integers")


def _captures(row: dict[str, Any], identity: dict[str, str], tick_hz: int,
              trial: Trial, declaration_sha256: str, ring_id: str) -> tuple[bytes, bytes]:
    """Align both observations at the first visit and end at the release clock."""
    origin = row["visits"][0]["begin_tick"]
    reclamation = row["reclamation"]
    stamps = reclamation["ticks"]
    end = stamps["reuse_clock"] - origin
    stop = stamps["barrier_clock"]
    if not row["activations"][-1]["tick"] < stamps["retire_clock"] < stop:
        raise ValueError("retirement or barrier misplaced against the last drain")
    quanta = []
    for quantum in reclamation["sweep_quanta"]:
        start, finish = quantum["start_tick"], quantum["end_tick"]
        if not stop <= start < finish < stamps["reuse_clock"]:
            raise ValueError("sweep outside barrier-to-reuse interval")
        quanta.append({"domain": ring_id, "start_tick": start - origin, "end_tick": finish - origin})
        stop = finish
    if not quanta or sum(q["bytes"] for q in reclamation["sweep_quanta"]) != reclamation["swept_capability_bytes"]:
        raise ValueError("swept footprint differs from recorded quanta")

    common = {"schema_version": 1, "complete": True, "identity": identity,
              "window": {"start_tick": 0, "end_tick": end, "tick_hz": tick_hz}}
    churn = canonical({
        **common,
        "domains": [{"id": ring_id, "period_ticks": end,
                     "background_ticks_per_period": trial.sweep_budget_ticks,
                     "quarantine_capacity_bytes": trial.quarantine_capacity_bytes}],
        "teardowns": [{"id": f"grant-{reclamation['span_base']:x}", "domain": ring_id,
                       "retire_tick": stamps["retire_clock"] - origin, "reuse_tick": end,
                       "swept_capability_bytes": reclamation["swept_capability_bytes"],
                       "quarantined_bytes": reclamation["quarantined_bytes"]}],
        "sweep_quanta": quanta,
    })
    activations = [{**a, "tick": a["tick"] - origin} for a in row["activations"]]
    queue = canonical({**common, "declaration_sha256": declaration_sha256, "cost_unit": "declaration_units",
                       "rings": [{"ring_id": ring_id, "world": "ring_reference", "activations": activations}]})
    return churn, queue


def _policies(visits: list[dict[str, int]], summary: ring_measurement.RingSummary) -> dict[str, Any]:
    """Exclude the upper image's extra full queues only from the matched comparison."""
    matched: dict[str, Any] = {}
    reference = None
    for policy in (1, summary.max_batch_size):
        pairs = [(v, a) for v, a in zip(visits, summary.activations, strict=True)
                 if v["policy"] == policy and v["offered"] <= summary.max_batch_size]
        requests = [r for _, a in pairs for r in a.requests]
        bursts = [v["offered"] for v, _ in pairs if v["offset"] == 0]
        if not requests or (reference is not None and reference != (bursts, requests)):
            raise ValueError("policies do not cover identical arrivals, operations, payloads and charges")
        reference = bursts, requests
        matched[str(policy)] = {
            "bursts": bursts, "requests": len(requests), "visits": len(pairs),
            "empty_drains": sum(a.batch_size == 0 for _, a in pairs),
            "visit_ticks": sum(v["elapsed_ticks"] for v, _ in pairs),
            "queue_high_water": max(a.queue_high_water for _, a in pairs),
            "batch_high_water": max(a.batch_size for _, a in pairs),
            "notifications": sum(a.notifications for _, a in pairs),
            "overhead_cost": sum(a.activation_overhead_cost for _, a in pairs),
            "request_cost": sum(r.cost for r in requests),
            "minimum_remaining_budget": min(a.remaining_budget for _, a in pairs),
        }
    return matched


def _responses(timing: dict[str, Any], charges: list[dict[str, Any]], batch: int, trial: Trial) -> dict[str, Any]:
    """Keep full-queue trials separate from both policies' matching bursts."""
    bursts = {item["arm_order"]: item for item in timing["bursts"]}
    deliveries = timing["deliveries"]
    if (len(bursts) != len(timing["bursts"]) or not deliveries
            or [r["publication_order"] for r in deliveries]
            != [r["publication_order"] for visit in charges for r in visit["requests"]]):
        raise ValueError("copy response population differs from charged publications")
    groups: dict[str, list[dict[str, int]]] = {}
    exceeded = []
    for delivery in deliveries:
        burst = bursts[delivery["arm_order"]]
        group = "full_queues" if burst["offered"] > batch else str(burst["policy"])
        groups.setdefault(group, []).append(delivery)
        if trial.response_budget_ticks is not None and delivery["client_ticks"] > trial.response_budget_ticks:
            exceeded.append(delivery["publication_order"])
    summaries = {
        name: {"requests": len(rows), "max_wait_ticks": max(row["wait_ticks"] for row in rows),
               "max_tail_ticks": max(row["tail_ticks"] for row in rows),
               "max_client_ticks": max(row["client_ticks"] for row in rows),
               "total_client_ticks": sum(row["client_ticks"] for row in rows)}
        for name, rows in groups.items()
    }
    return {**timing, "groups": summaries, "late_publications": exceeded,
            "within_budget": not exceeded if trial.response_budget_ticks is not None else None}


def _analyze(root: Path, retained: dict[str, Any], observed: dict[str, Any], declaration: bytes,
             tick_hz: int, trial: Trial, profile_sha256: str) -> dict[str, Any]:
    """Derive expected capture identities from the pinned report, independent of replay."""
    composition = {"profile_sha256": profile_sha256, "layout": retained["layout"], "sites": retained["sites"],
                   "declaration_sha256": retained["declaration_sha256"], "trial": asdict(trial),
                   "schedule": [{key: v[key] for key in ("policy", "offered", "offset", "count")}
                                for v in retained["visits"]]}
    identity = {"roster_revision": _REVISION, "image_sha256": retained["elf_sha256"],
                "composition_sha256": digest_bytes(canonical(composition))}
    expected_churn, expected_queue = _captures(retained, identity, tick_hz, trial, retained["declaration_sha256"],
                                              retained["ring_id"])
    churn, queue = _captures(observed, identity, tick_hz, trial, digest_bytes(declaration), retained["ring_id"])
    result = ring_measurement.analyze(queue, canonical({**identity, "capture_sha256": digest_bytes(expected_queue)}),
                                      root, declaration_blob=declaration)
    allocation = join_allocation(result, churn, canonical({**identity, "capture_sha256": digest_bytes(expected_churn)}))
    if any(canonical(value) != canonical(retained[key]) for key, value in observed.items()):
        raise ValueError("measured visits, charges, retirement or trace differ from the retained report")
    policies = _policies(observed["visits"], result.rings[0])
    return {
        "elf_sha256": retained["elf_sha256"], "raw_trace_sha256": retained["raw_trace_sha256"],
        "trace_sha256": observed["trace_sha256"], "terminal_order": observed["terminal_order"],
        "charge_evidence_sha256": retained["charge_evidence_sha256"],
        "origin_tick": observed["visits"][0]["begin_tick"], "reclamation": observed["reclamation"],
        "allocation": allocation, "ring": asdict(result), "matched_policies": policies,
        "within_trial_limits": allocation["within_declared_limits"] and not result.findings,
    }


def analyze_retained_captures(root: Path, trial: Trial) -> dict[str, Any]:
    """Reconstruct and check both exact images before joining their separate accounting verdicts."""
    root = root.resolve()
    snapshots: dict[Path, bytes] = {}
    report, reference = composition_copy._retained_report(root, snapshots, f"{ARCHIVE}/report.json", _MANIFEST)
    if (report["milestone_acceptance"] != "open" or report["full_roster"] or report["production_admission"]
            or set(report["results"]) != {"lower", "upper"}):
        raise ValueError("unexpected standalone measurement population")
    profile = composition_copy._capture(snapshots, root / "model/config/verifiedos.json", report["profile_sha256"])
    tick_hz, divisor = copy_measurement.timebase(profile)
    declaration = composition_copy._capture(snapshots, root / ring.DECLARATION)
    world = ring_measurement._read_declaration(root, declaration)["worlds"][0]
    if world["world"] != "ring_reference":
        raise ValueError("missing scalar copy reference world")
    product = copy_replay._load(root, snapshots)
    sources = (*python_dependencies.sources(root, ("tools/vos/cli/ring_measurement.py",)),
               *assembly_sources.PACKAGE_DATA)
    helpers = file_digests(root, sources)

    def member(name: str) -> bytes:
        return composition_copy._capture(snapshots, root / ARCHIVE / name, report["files"][name])

    stream = gzip.decompress(member("package.s.gz"))
    if (digest_bytes(stream) != report["assembly_sha256"]
            or report["assembly_sha256"] != product.record["target_record"]["assembly_sha256"]
            or report["service_sha256"] != digest_bytes(product.body)):
        raise ValueError("retained copy program differs from the qualified service")
    placements: dict[str, Any] = {}
    for name in ("lower", "upper"):
        row = report["results"][name]
        visits = copy_measurement.schedule(world, wrap=name == "upper")
        base = product.record["layouts"][name]["entry"]
        elf, layout, sites = copy_measurement.assemble(root, stream, base, visits, world, product)
        if (elf != gzip.decompress(member(f"{name}.elf.gz")) or layout != row["layout"]
                or sites != row["sites"] or row["htif_exit"] != 0):
            raise ValueError(f"{name}: image, measurement sites or exit differ")
        bindings = {"schema_version": 1, "elf_sha256": digest_bytes(elf),
                    "raw_trace_sha256": row["raw_trace_sha256"], "declaration_sha256": digest_bytes(declaration)}
        descriptor = {**bindings, "layout": layout, "ring_id": row["ring_id"],
                      "charge_evidence_sha256": row["charge_evidence_sha256"]}
        if canonical(descriptor) != member(f"{name}.json"):
            raise ValueError(f"{name}: measurement descriptor differs")
        bounds = world["ring"]
        expected = ring_trace.CopyRingInputs(row["elf_sha256"], row["raw_trace_sha256"],
                                             ring_measurement._scalar_layout(layout),
                                             bounds["capacity"], bounds["index_span"])
        with tempfile.TemporaryDirectory(prefix="copy-visits-") as work:
            log = Path(work) / "trace.log"
            compressed = io.BytesIO(member(f"{name}.log.gz"))
            with gzip.GzipFile(fileobj=compressed) as source, log.open("wb") as destination:
                shutil.copyfileobj(source, destination)
            work_reader = copy_work.Observer(product, base + copy_activation.SERVICE_OFFSET,
                                             sites["begin_clock"], layout["drain_checkpoint"])
            slots = copy_slots.Observer(product.config, expected.layout, sites)
            replay = copy_visit_replay.Observer(work_reader, slots, product.config, expected.layout, sites,
                                                visits, divisor)
            observed = copy_measurement.measure(elf, log, expected, sites, visits, world, divisor=divisor,
                                                instruction=replay.instruction, traffic=replay.traffic)
        attributed = work_reader.finish(visits, observed, divisor)
        charges = canonical({**bindings, "cost_unit": "declaration_units", "activations": observed["charges"]})
        if charges != member(f"{name}.charges.json") or digest_bytes(charges) != row["charge_evidence_sha256"]:
            raise ValueError(f"{name}: measured debits differ from the retained charges")
        # The archive predates the additional observations. Keep its exact
        # comparison, then join the new events by publication and scanned span.
        timing = observed.pop("response")
        history = observed.pop("holder_history")
        inventory = observed.pop("holder_inventory")
        item = _analyze(root, row, observed, declaration, tick_hz, trial, report["profile_sha256"])
        if [(h["base"], h["checked_bytes"]) for h in history.values()] != [
                (q["base"], q["bytes"]) for q in row["reclamation"]["sweep_quanta"]]:
            raise ValueError("holder history does not cover the recorded sweep")
        item["holder_history"] = history
        item["holder_inventory"] = inventory
        item["work"] = attributed
        item["execution"] = replay.finish()
        ledger = attributed["accounting"]
        if (ledger["instructions"]["caller"] != item["execution"]["caller_instructions"]
                or ledger["end_order_exclusive"] != item["execution"]["instructions"] + ledger["instructions"]["caller"]
                or ledger["overhead_declaration_units"] + sum(r["declaration_units"] for r in ledger["requests"])
                != sum(a["cost"] for a in item["ring"]["rings"][0]["activations"])):
            raise ValueError("copy work differs from the decoded execution or declaration charges")
        item["slots"] = slots.finish(work_reader.calls, timing["deliveries"])
        item["response"] = _responses(timing, row["charges"], bounds["max_batch_size"], trial)
        if item["response"]["within_budget"] is False:
            item["within_trial_limits"] = False
        placements[name] = item
    if placements["lower"]["matched_policies"] != placements["upper"]["matched_policies"]:
        raise ValueError("translated placements disagree on the matched workload")
    copy_measurement.compare_responses(placements["lower"]["response"], placements["upper"]["response"])
    first = placements["lower"]["work"]["visits"]
    if first != placements["upper"]["work"]["visits"][:len(first)]:
        raise ValueError("translated placements disagree on charged visit work")
    requests = placements["lower"]["work"]["accounting"]["requests"]
    if requests != placements["upper"]["work"]["accounting"]["requests"][:len(requests)]:
        raise ValueError("translated placements disagree on request work")
    first_slots = placements["lower"]["slots"]["deliveries"]
    if first_slots != placements["upper"]["slots"]["deliveries"][:len(first_slots)]:
        raise ValueError("translated placements disagree on matched slot histories")
    composition_copy._stable(snapshots)
    if helpers != file_digests(root, sources):
        raise ValueError("measurement sources changed during replay")
    return {
        "schema_version": 7, "scope": "retained standalone copy workload and trial limits",
        "milestone_acceptance": "open", "full_roster": False, "production_admission": False,
        "installed_reservations": False, "archive_revision": _REVISION, "manifest_sha256": _MANIFEST,
        "report": reference, "profile_sha256": report["profile_sha256"], "sources_sha256": helpers,
        "trial": asdict(trial), "placements": placements,
        "within_trial_limits": all(item["within_trial_limits"] for item in placements.values()),
    }
