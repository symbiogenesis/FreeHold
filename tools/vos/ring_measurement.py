# SPDX-License-Identifier: Apache-2.0
"""Analyze supplied ring observations under the roster-measurement contract.

The declaration reader owns limits. This instrument checks captured arithmetic,
not producer truth, an admitted roster, notification protocol or target WCET.
"""

import hashlib
import json
import re
from dataclasses import dataclass
from fractions import Fraction
from itertools import pairwise
from pathlib import Path
from typing import cast

from vos import ring as ring_owner
from vos.jsonc import Json
from vos.jsonutil import unique_object
from vos.ring_trace import (
    CopyRingInputs,
    CopyRingLayout,
    CopyRingObservation,
    CopySubmitSites,
    observe_bound_copy_ring,
)

COST_FIELDS = ("validation_cost", "device_service_bound", "cancellation_cleanup_cost",
               "completion_publication_cost")
REQUEST_BOUNDS = {**{field: field for field in COST_FIELDS},
                  "payload_bytes": "max_payload_bytes",
                  "segment_count": "max_segment_count", "notifications": "max_notifications"}
IDENTITY_FIELDS = {"roster_revision", "image_sha256", "composition_sha256"}
SCOPE = "host capture analysis; target acceptance pending"


@dataclass(frozen=True)
class Rate:
    numerator: int
    denominator: int


@dataclass(frozen=True)
class Window:
    start_tick: int
    end_tick: int
    tick_hz: int


@dataclass(frozen=True)
class RequestAccounting:
    operation: str
    observed: dict[str, int]
    declared_bounds: dict[str, int]
    cost: int


@dataclass(frozen=True)
class Activation:
    tick: int
    queue_high_water: int
    batch_size: int
    notifications: int
    generated_notifications: int
    activation_overhead_cost: int
    cost: int
    remaining_budget: int
    requests: tuple[RequestAccounting, ...]


@dataclass(frozen=True)
class RingSummary:
    ring_id: str
    world: str
    capacity: int
    max_batch_size: int
    slot_budget: int
    queue_high_water: int
    batch_high_water: int
    max_activation_cost: int
    request_count: int
    observed_notifications: int
    generated_notifications: int
    observed_interval_ticks: int
    observed_notifications_per_second: Rate | None
    activation_gaps_ticks: tuple[int, ...]
    unmeasured_tail_ticks: int
    activations: tuple[Activation, ...]


@dataclass(frozen=True)
class Analysis:
    schema_version: int
    scope: str
    milestone_acceptance: str
    verdict: str
    identity: dict[str, str]
    capture_sha256: str
    expected_identity_sha256: str
    declaration_sha256: str
    cost_unit: str
    window: Window
    rings: tuple[RingSummary, ...]
    findings: tuple[str, ...]


def _noninteger(_value: str) -> None:
    raise ValueError("floating-point and non-finite numbers are unsupported")


def _decode(blob: bytes) -> Json:
    return cast(Json, json.loads(blob.decode("utf-8"), object_pairs_hook=unique_object,
                                 parse_float=_noninteger, parse_constant=_noninteger))


def _object(value: Json, keys: set[str], where: str) -> dict[str, Json]:
    if not isinstance(value, dict) or value.keys() != keys:
        raise ValueError(f"{where}: expected fields {', '.join(sorted(keys))}")
    return value


def _array(value: Json, where: str, *, nonempty: bool = False) -> list[Json]:
    if not isinstance(value, list) or (nonempty and not value):
        raise ValueError(f"{where}: expected {'nonempty ' if nonempty else ''}array")
    return value


def _name(value: Json, where: str) -> str:
    if not isinstance(value, str) or not value or value.strip() != value:
        raise ValueError(f"{where}: expected nonempty identifier without outer whitespace")
    return value


def _number(value: Json, where: str, *, positive: bool = False) -> int:
    if type(value) is not int or value < (1 if positive else 0):
        raise ValueError(f"{where}: expected {'positive' if positive else 'nonnegative'} integer")
    return value


def _digest(value: Json, where: str, *, revision: bool = False) -> str:
    pattern = r"(?:[0-9a-f]{40}|[0-9a-f]{64})" if revision else r"[0-9a-f]{64}"
    if not isinstance(value, str) or re.fullmatch(pattern, value) is None:
        raise ValueError(f"{where}: expected full lowercase {'Git' if revision else 'SHA-256'} digest")
    return value


def _check_limit(observed: int, limit: int, where: str, findings: list[str]) -> None:
    if observed > limit:
        findings.append(f"{where}: observed {observed} exceeds declared {limit}")


def _records(world: ring_owner.World) -> dict[str, dict[str, int]]:
    fields = world["operation_record_fields"]
    required = {*REQUEST_BOUNDS.values(), "max_requests_drained"}
    if len(fields) != len(set(fields)) or set(fields) != required:
        raise ValueError(f"world {world['world']}: unsupported or repeated operation record fields")
    records: dict[str, dict[str, int]] = {}
    for index, operation in enumerate(world["operations"]):
        name = _name(operation["name"], f"world {world['world']}/operations/{index}/name")
        if name in records:
            raise ValueError(f"world {world['world']}: repeated operation {name}")
        records[name] = {
            field: _number(value, f"world {world['world']}/operations/{name}/{field}")
            for field, value in zip(fields, operation["record"], strict=True)
        }
    return records


def _read_declaration(root: Path, blob: bytes) -> ring_owner.Declaration:
    # The owning reader validates shapes. Apply strict JSON parsing to the same snapshot.
    _decode(blob)
    try:
        declaration = ring_owner.declaration(root, blob=blob)
    except ring_owner.RingError as error:
        raise ValueError(f"ring declaration: {error}") from error
    if (root / ring_owner.DECLARATION).read_bytes() != blob:
        raise ValueError("ring declaration changed during analysis")
    return declaration


def _activation(value: Json, world: ring_owner.World, records: dict[str, dict[str, int]],
                where: str, findings: list[str]) -> Activation:
    row = _object(value, {"tick", "queue_high_water", "notifications",
                          "activation_overhead_cost", "requests"}, where)
    tick = _number(row["tick"], f"{where}/tick")
    high_water = _number(row["queue_high_water"], f"{where}/queue_high_water")
    notifications = _number(row["notifications"], f"{where}/notifications")
    overhead = _number(row["activation_overhead_cost"], f"{where}/activation_overhead_cost")
    requests = _array(row["requests"], f"{where}/requests")
    constants = world["ring"]
    _check_limit(high_water, constants["capacity"], f"{where}/queue_high_water", findings)
    _check_limit(len(requests), constants["max_batch_size"], f"{where}/batch_size", findings)
    accounting: list[RequestAccounting] = []
    represented: set[str] = set()
    for index, request in enumerate(requests):
        location = f"{where}/requests/{index}"
        observed = _object(request, {"operation", *REQUEST_BOUNDS}, location)
        operation = _name(observed["operation"], f"{location}/operation")
        if operation not in records:
            raise ValueError(f"{location}: undeclared operation {operation}")
        limits = records[operation]
        charges = {field: _number(observed[field], f"{location}/{field}")
                   for field in REQUEST_BOUNDS}
        for field, bound in REQUEST_BOUNDS.items():
            _check_limit(charges[field], limits[bound], f"{location}/{field}", findings)
        if operation not in represented:
            _check_limit(len(requests), limits["max_requests_drained"],
                         f"{where}/{operation}/max_requests_drained", findings)
            represented.add(operation)
        accounting.append(RequestAccounting(operation, charges, limits,
                                             sum(charges[field] for field in COST_FIELDS)))
    cost = overhead + sum(request.cost for request in accounting)
    _check_limit(cost, constants["slot_budget"], f"{where}/activation_cost", findings)
    return Activation(tick, high_water, len(requests), notifications,
                      sum(request.observed["notifications"] for request in accounting),
                      overhead, cost, constants["slot_budget"] - cost, tuple(accounting))


def _ring(value: Json, worlds: dict[str, ring_owner.World], window: Window,
          findings: list[str]) -> RingSummary:
    row = _object(value, {"ring_id", "world", "activations"}, "ring")
    name = _name(row["ring_id"], "ring_id")
    world_name = _name(row["world"], f"{name}/world")
    if world_name not in worlds:
        raise ValueError(f"{name}: undeclared world {world_name}")
    world = worlds[world_name]
    # The declaration reader checks integer types; its numeric relationships are
    # owned by the generated campaign. Refuse invalid domains before comparisons.
    for field in ("capacity", "max_batch_size", "slot_budget"):
        _number(world["ring"][field], f"world {world_name}/ring/{field}")
    records = _records(world)
    activations = tuple(_activation(value, world, records, f"{name}/activations/{index}", findings)
                        for index, value in enumerate(_array(row["activations"],
                                                             f"{name}/activations", nonempty=True)))
    previous = window.start_tick - 1
    for activation in activations:
        if not window.start_tick <= activation.tick < window.end_tick or activation.tick <= previous:
            raise ValueError(f"{name}: activation ticks must strictly increase inside the window")
        previous = activation.tick
    duration = activations[-1].tick - window.start_tick
    notifications = sum(activation.notifications for activation in activations)
    rate = Fraction(notifications * window.tick_hz, duration) if duration else None
    constants = world["ring"]
    return RingSummary(name, world_name, constants["capacity"], constants["max_batch_size"],
                       constants["slot_budget"], max(row.queue_high_water for row in activations),
                       max(row.batch_size for row in activations), max(row.cost for row in activations),
                       sum(row.batch_size for row in activations), notifications,
                       sum(row.generated_notifications for row in activations),
                       duration, Rate(rate.numerator, rate.denominator) if rate is not None else None,
                       tuple(right.tick - left.tick for left, right in pairwise(activations)),
                       window.end_tick - activations[-1].tick, activations)


def analyze(capture_blob: bytes, expected_blob: bytes, root: Path, *,
            declaration_blob: bytes | None = None) -> Analysis:
    """Refuse malformed bindings; return finite-capture bound findings and exact rates."""
    expected = _object(_decode(expected_blob), IDENTITY_FIELDS | {"capture_sha256"}, "expected identity")
    capture = _object(_decode(capture_blob), {"schema_version", "complete", "identity", "window",
                                             "declaration_sha256", "cost_unit", "rings"}, "capture")
    if _number(capture["schema_version"], "schema_version") != 1:
        raise ValueError("unsupported capture schema_version")
    if capture["complete"] is not True:
        raise ValueError("capture is not complete")
    if capture["cost_unit"] != "declaration_units":
        raise ValueError("cost_unit must be declaration_units, without conversion to clock ticks")
    identity = _object(capture["identity"], IDENTITY_FIELDS, "identity")
    checked: dict[str, str] = {}
    for field in sorted(IDENTITY_FIELDS):
        wanted = _digest(expected[field], f"expected/{field}", revision=field == "roster_revision")
        actual = _digest(identity[field], f"identity/{field}", revision=field == "roster_revision")
        if actual != wanted:
            raise ValueError(f"identity mismatch: {field}")
        checked[field] = actual
    capture_hash = hashlib.sha256(capture_blob).hexdigest()
    if _digest(expected["capture_sha256"], "expected/capture_sha256") != capture_hash:
        raise ValueError("capture_sha256 does not bind the supplied capture bytes")
    if declaration_blob is None:
        declaration_blob = (root / ring_owner.DECLARATION).read_bytes()
    declaration_hash = hashlib.sha256(declaration_blob).hexdigest()
    if _digest(capture["declaration_sha256"], "declaration_sha256") != declaration_hash:
        raise ValueError("declaration_sha256 does not bind the current ring declaration")
    declaration = _read_declaration(root, declaration_blob)
    worlds = {world["world"]: world for world in declaration["worlds"]}
    times = _object(capture["window"], {"start_tick", "end_tick", "tick_hz"}, "window")
    window = Window(_number(times["start_tick"], "window/start_tick"),
                    _number(times["end_tick"], "window/end_tick"),
                    _number(times["tick_hz"], "window/tick_hz", positive=True))
    if window.end_tick <= window.start_tick:
        raise ValueError("window must have positive duration")
    findings: list[str] = []
    rings = tuple(_ring(value, worlds, window, findings)
                  for value in _array(capture["rings"], "rings", nonempty=True))
    if len({ring.ring_id for ring in rings}) != len(rings):
        raise ValueError("repeated ring_id")
    return Analysis(1, SCOPE, "open", "exceeds_limits" if findings else "within_limits",
                    checked, capture_hash, hashlib.sha256(expected_blob).hexdigest(),
                    declaration_hash, "declaration_units", window, rings, tuple(findings))


def _scalar_layout(value: Json) -> CopyRingLayout:
    addresses = ("ring_base", "send_address", "notification_identity", "tohost",
                 "length_output", "request_output", "drain_checkpoint",
                 "submit_head_store", "drain_clock_address")
    routines = ("initialize", "submit", "take", "take_snapshot")
    row = _object(value, set(addresses + routines + ("take_index_loads", "submit_stores")), "layout")
    numbers = {field: _number(row[field], f"layout/{field}") for field in addresses}

    def sites(field: str, count: int) -> list[int]:
        values = _array(row[field], f"layout/{field}")
        if len(values) != count:
            raise ValueError(f"layout/{field}: expected {count} coordinates")
        return [_number(value, f"layout/{field}/{index}") for index, value in enumerate(values)]

    spans = {field: range(*sites(field, 2), 4) for field in routines}
    head_load, tail_load = sites("take_index_loads", 2)
    generation, request, operation, length = sites("submit_stores", 4)
    return CopyRingLayout(
        numbers["ring_base"], numbers["send_address"], numbers["notification_identity"],
        numbers["tohost"], spans["initialize"], spans["submit"], spans["take"],
        (head_load, tail_load), spans["take_snapshot"], numbers["length_output"],
        numbers["request_output"], numbers["drain_checkpoint"],
        CopySubmitSites((generation, request, operation, length), numbers["submit_head_store"]),
        numbers["drain_clock_address"],
    )


def project_scalar(descriptor: bytes, charge_bytes: bytes, elf_bytes: bytes, raw_trace: bytes | Path,
                   root: Path) -> dict[str, Json]:
    """Join the bounded replay to supplied charges and project one analyzer ring entry."""
    bindings = {"elf_sha256", "raw_trace_sha256", "declaration_sha256"}
    evidence = _object(_decode(descriptor),
                       {"schema_version", *bindings, "charge_evidence_sha256", "ring_id", "layout"},
                       "scalar ring evidence")
    if _number(evidence["schema_version"], "schema_version") != 1:
        raise ValueError("unsupported scalar ring evidence schema_version")
    charge_hash = hashlib.sha256(charge_bytes).hexdigest()
    if _digest(evidence["charge_evidence_sha256"], "charge_evidence_sha256") != charge_hash:
        raise ValueError("charge_evidence_sha256 does not bind the supplied charge evidence")
    charge_evidence = _object(_decode(charge_bytes), {"schema_version", *bindings,
                                                    "cost_unit", "activations"}, "scalar ring charges")
    if _number(charge_evidence["schema_version"], "charge evidence schema_version") != 1:
        raise ValueError("unsupported scalar ring charge evidence schema_version")
    if charge_evidence["cost_unit"] != "declaration_units":
        raise ValueError("scalar ring charge evidence requires declaration_units")
    for field in sorted(bindings):
        if charge_evidence[field] != evidence[field]:
            raise ValueError(f"scalar ring charge evidence has a different {field}")
    declaration_blob = (root / ring_owner.DECLARATION).read_bytes()
    declaration_hash = _digest(evidence["declaration_sha256"], "declaration_sha256")
    if hashlib.sha256(declaration_blob).hexdigest() != declaration_hash:
        raise ValueError("declaration_sha256 does not bind the current ring declaration")
    declaration = _read_declaration(root, declaration_blob)
    world = next((row for row in declaration["worlds"] if row["world"] == "ring_reference"), None)
    if world is None:
        raise ValueError("scalar copy ring requires the ring_reference declaration")
    _records(world)
    ring = world["ring"]
    layout = _scalar_layout(evidence["layout"])
    expected = CopyRingInputs(_digest(evidence["elf_sha256"], "elf_sha256"),
                              _digest(evidence["raw_trace_sha256"], "raw_trace_sha256"),
                              layout, ring["capacity"], ring["index_span"])
    observation = observe_bound_copy_ring(elf_bytes, raw_trace, expected)
    activations = project_activations(observation, charge_evidence["activations"], world)
    if (root / ring_owner.DECLARATION).read_bytes() != declaration_blob:
        raise ValueError("ring declaration changed during scalar projection")
    return {
        "scope": "bounded scalar ring projection",
        "evidence_sha256": hashlib.sha256(descriptor).hexdigest(),
        "charge_evidence_sha256": charge_hash,
        "elf_sha256": expected.elf_sha256,
        "raw_trace_sha256": expected.raw_trace_sha256,
        "declaration_sha256": declaration_hash,
        "terminal_trace_order": observation.terminal_order,
        "cost_unit": "declaration_units",
        "ring": {"ring_id": _name(evidence["ring_id"], "ring_id"),
                 "world": world["world"], "activations": activations},
    }


def project_activations(observation: CopyRingObservation, charge_rows: Json,
                        world: ring_owner.World) -> list[Json]:
    """Join one finished trace to its ordered activation and publication debits."""
    ring = world["ring"]
    if (observation.trailing_takes or observation.trailing_notification_orders
            or observation.trailing_queue_high_water):
        raise ValueError("scalar copy ring has activity or outstanding work after its last checkpoint")

    charges = _array(charge_rows, "activations")
    if len(charges) != len(observation.drains):
        raise ValueError("activation charge count differs from observed drain count")
    activations: list[Json] = []
    for drain, value in zip(observation.drains, charges, strict=True):
        row = _object(value, {"trace_order", "activation_overhead_cost", "requests"}, "activation charge")
        if _number(row["trace_order"], "activation trace_order") != drain.trace_order:
            raise ValueError("activation charge does not bind the observed drain checkpoint")
        completed = drain.completed
        request_charges = _array(row["requests"], "request charges")
        if len(request_charges) != len(completed):
            raise ValueError("request charge count differs from observed completion count")
        requests: list[Json] = []
        for completion, request_value in zip(completed, request_charges, strict=True):
            submission = completion.submission
            costs = _object(request_value, {"publication_order", *COST_FIELDS, "segment_count",
                                            "notifications"}, "request charge")
            publication = _number(costs["publication_order"], "request publication_order")
            if submission is None or publication != submission.publication_order:
                raise ValueError("request charge does not bind the observed submission publication")
            if (submission.generation != ring["session_generation"]
                    or submission.operation >= len(world["operations"])):
                raise ValueError("observed request generation or operation differs from the declaration")
            requests.append({
                "operation": world["operations"][submission.operation]["name"],
                "payload_bytes": completion.payload_bytes,
                **{field: _number(costs[field], f"request/{field}") for field in
                   (*COST_FIELDS, "segment_count", "notifications")},
            })
        activations.append({
            "tick": drain.clock_tick,
            "queue_high_water": drain.queue_high_water,
            "notifications": drain.notification_stores,
            "activation_overhead_cost": _number(row["activation_overhead_cost"], "activation_overhead_cost"),
            "requests": requests,
        })
    return activations
