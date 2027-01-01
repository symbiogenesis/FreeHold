# SPDX-License-Identifier: Apache-2.0
"""Project [offline request timelines](../../docs/implementation/contracts/roster-measurement.md#inspecting-a-request-offline)
from checked development measurements without copying their data values.
"""

from itertools import zip_longest
from typing import TYPE_CHECKING, Any, TypedDict, cast

from vos import ring, ring_measurement
from vos.receipts import digest, digest_bytes

if TYPE_CHECKING:
    from pathlib import Path

    from vos.jsonc import Json


class Event(TypedDict):
    position: int
    source: str
    event: str


class Request(TypedDict):
    ring: str
    session: int | None
    generation: int
    request_id: int
    publication: int
    operation: str | None
    events: list[Event]
    unobserved: list[str]


def _operation(root: Path, report: dict[str, Any], *, installed: bool) -> str | None:
    # Both fixed callers pass ordinal zero in x13. The installed reader
    # [checks that argument](roster_copy.py#inspect) in the image. Recovery
    # only binds the [caller source](copy_partition.py#entry) to the capture.
    blob = (root / ring.DECLARATION).read_bytes()
    if digest_bytes(blob) != report["declaration_sha256"]:
        raise ValueError("timeline declaration differs from captured interface")
    declaration = ring_measurement._read_declaration(root, blob)
    world, = (row for row in declaration["worlds"] if row["world"] == "ring_reference")
    if not installed and digest(root / "tools/vos/copy_partition.py") != report["caller_sha256"]:
        return None
    return world["operations"][0]["name"]


def _scheduled(report: dict[str, Any], operation: str | None) -> list[Request]:
    old, fresh = report["interrupted"], report["fresh"]
    retired, delivered = old["trace_orders"], fresh["trace_orders"]
    return [
        Request(ring="copy", **old["identity"], operation=operation, publication=retired["publication"],
                unobserved=["notification", "terminal store"], events=[
                    Event(position=retired["publication"], source="service", event="published"),
                    Event(position=retired["fault"], source="service", event="fault"),
                    Event(position=retired["acquisition"], source="client", event="acquired request"),
                    Event(position=retired["request"], source="supervisor", event="requested retirement"),
                    Event(position=retired["bitmap"], source="kernel", event="revoked grants"),
                    Event(position=retired["reset_finish"], source="kernel", event="finished reset"),
                    Event(position=retired["retirement_ack"], source="kernel", event="acknowledged retirement"),
                    Event(position=retired["restart_entry"], source="service", event="restarted"),
                    Event(position=retired["empty_timer"], source="timer", event="empty queue visit"),
                    Event(position=retired["retirement_result"], source="client", event="peer_restarted"),
                    Event(position=old["repeat_refusal"], source="client", event="repeat retirement refused"),
                ]),
        Request(ring="copy", **fresh["identity"], operation=operation, publication=delivered["publication"],
                unobserved=[], events=[
                    Event(position=delivered["publication"], source="service", event="published"),
                    Event(position=delivered["live_timer"], source="timer", event="live queue visit"),
                    Event(position=delivered["stale_refusal"], source="client", event="old descriptor refused"),
                    Event(position=delivered["delayed_refusal"], source="client", event="delayed reply refused"),
                    Event(position=delivered["resume"], source="timer", event="resumed service"),
                    Event(position=delivered["notification"], source="service", event="notification"),
                    Event(position=delivered["terminal"], source="service", event="terminal store"),
                    Event(position=delivered["post_terminal_fault"], source="service", event="fault"),
                    Event(position=delivered["delivery_result"], source="client", event="delivered"),
                    Event(position=fresh["duplicate_refusal"], source="client", event="duplicate delivery refused"),
                ]),
    ]


def _installed(report: dict[str, Any], operation: str | None) -> list[Request]:
    queue = report["ring"]
    return [
        Request(ring="copy", session=None, generation=queue["generation"], request_id=queue["request"],
                operation=operation, publication=queue["publication_effect"],
                unobserved=["session", "notification", "client outcome"], events=[
                    Event(position=queue["publication_effect"], source="vos_copy_submit", event="published"),
                    Event(position=queue["wake_decision_effect"], source="vos_copy_submit",
                          event="wake requested" if queue["wake_requested"] else "no wake requested"),
                    Event(position=queue["terminal_effect"], source="vos_copy_take", event="terminal store"),
                ]),
    ]


def project(root: Path, report: dict[str, Any], *, installed: bool) -> dict[str, Any]:
    operation = _operation(root, report, installed=installed)
    requests = (_installed if installed else _scheduled)(report, operation)
    return {"schema": "ipc-timeline-v1", "scope": report["scope"], "image_sha256": report["image_sha256"],
            "manifest_sha256": report["capture_manifest_sha256" if installed else "archive_manifest_sha256"],
            "declaration_sha256": report["declaration_sha256"], "world": "ring_reference",
            "milestone_acceptance": report["milestone_acceptance"], "production_admission": report["production_admission"],
            "full_roster": report["full_roster"], "operation_source": "installed caller" if installed else "caller source",
            "position_unit": "public effect number" if installed else "instruction order", "requests": requests}


def timed(report: dict[str, Any], placement: str) -> dict[str, Any]:
    """Join [timed delivery evidence](../../docs/implementation/contracts/roster-measurement.md#following-timed-requests-through-slot-reuse)
    from one checked pair of traces. Each publication remains distinct across slot reuse.
    """
    verdicts = {name: report["placements"][name]["within_trial_limits"] for name in ("lower", "upper")}
    if report["within_trial_limits"] is not True or any(passed is not True for passed in verdicts.values()):
        raise ValueError("timed timeline requires both trial verdicts")
    item = report["placements"][placement]
    ring_row, = item["ring"]["rings"]
    charged = ((i, request) for i, visit in enumerate(ring_row["activations"]) for request in visit["requests"])
    offers = ((burst, j + 1) for burst in item["response"]["bursts"] for j in range(burst["offered"]))
    requests: list[Request] = []
    reclaimed: dict[int, int] = {}
    for index, (delivery, slot, work, (visit, charge), (burst, number)) in enumerate(zip(
            item["response"]["deliveries"], item["slots"]["deliveries"], item["work"]["accounting"]["requests"],
            charged, offers, strict=True)):
        window = item["work"]["visits"][visit]
        publication = delivery["publication_order"]
        notify = number == 1
        if (delivery["request"] != number or delivery["arm_order"] != burst["arm_order"]
                or work["visit"] != visit or slot["slot"] != index % ring_row["capacity"]
                or work["declaration_units"] != charge["cost"]
                or slot["submitted_order"] <= reclaimed.get(slot["slot"], 0)
                or not slot["publication_order"] == publication == work["publication_order"]
                or slot["tail_order"] != delivery["tail_order"]
                or charge["observed"]["notifications"] != int(notify)
                or (requests and requests[-1]["publication"] >= publication)):
            raise ValueError("timed request differs across observations")
        source = f"slot {slot['slot']}"
        events = [
            Event(position=slot["submitted_order"], source=source, event="submitted"),
            Event(position=publication, source="producer", event="published"),
            Event(position=delivery["exchange_order"], source="producer",
                  event="wake requested" if notify else "no wake requested"),
        ]
        if notify:
            events.append(Event(position=burst["send_order"], source="producer", event="notification"))
        events.extend([
            Event(position=window["begin_order"], source=f"visit {visit}", event="charged visit began"),
            Event(position=delivery["service_order"], source="consumer", event="take entered"),
            Event(position=slot["reclaimed_order"], source=source, event="reclaimed"),
            Event(position=delivery["tail_order"], source="consumer", event="terminal store"),
            Event(position=delivery["client_order"], source="caller", event="last output read"),
        ])
        orders = [event["position"] for event in events]
        if (orders != sorted(set(orders)) or orders[0] <= burst["recheck_order"]
                or orders[-1] >= window["end_order"]):
            raise ValueError("timed request observations out of order")
        reclaimed[slot["slot"]] = slot["reclaimed_order"]
        requests.append(Request(ring=ring_row["ring_id"], session=None, generation=delivery["generation"],
                                request_id=number, publication=publication, operation=charge["operation"],
                                events=events, unobserved=["session"]))
    if not requests or len(requests) != ring_row["request_count"]:
        raise ValueError("incomplete timed request observations")
    return {"schema": "ipc-timeline-v1", "scope": report["scope"], "image_sha256": item["elf_sha256"],
            "placement": placement, "trial": report["trial"], "within_trial_limits": verdicts,
            "manifest_sha256": report["manifest_sha256"], "declaration_sha256": item["ring"]["declaration_sha256"],
            "world": ring_row["world"], "milestone_acceptance": report["milestone_acceptance"],
            "production_admission": report["production_admission"], "full_roster": report["full_roster"],
            "operation_source": "charged timed calls", "position_unit": "instruction order", "requests": requests}


def _baseline_requests(value: Json) -> list[dict[str, Json]]:
    """Validate all saved rows, even when an earlier observation differs."""
    rows = ring_measurement._array(value, "baseline requests", nonempty=True)
    checked = []
    for item in rows:
        row = ring_measurement._object(item, set(Request.__required_keys__), "baseline request")
        ring_measurement._name(row["ring"], "ring")
        if row["operation"] is not None:
            ring_measurement._name(row["operation"], "operation")
        # The [copy client key](../../components/copy-service/include/vos_copy_client.h)
        # has three 32-bit fields. Only generation must be nonzero.
        for key in ("session", "generation", "request_id"):
            if key == "session" and row[key] is None:
                continue
            if ring_measurement._number(row[key], key, positive=key == "generation") >= 1 << 32:
                raise ValueError(f"baseline {key} exceeds 32 bits")
        ring_measurement._number(row["publication"], "publication", positive=True)
        for event in ring_measurement._array(row["events"], "baseline events", nonempty=True):
            sample = ring_measurement._object(event, set(Event.__required_keys__), "baseline event")
            ring_measurement._number(sample["position"], "position", positive=True)
            ring_measurement._name(sample["source"], "source")
            ring_measurement._name(sample["event"], "event")
        for field in ring_measurement._array(row["unobserved"], "unobserved"):
            ring_measurement._name(field, "unobserved field")
        checked.append(row)
    return checked


def compare(view: dict[str, Any], baseline: bytes) -> dict[str, Any]:
    """Compare observations only. A saved display never supplies evidence to the analyzer."""
    reference = ring_measurement._object(ring_measurement._decode(baseline), set(view), "baseline")
    for key in ("schema", "scope", "position_unit", "world", "declaration_sha256", "operation_source"):
        if reference[key] != view[key]:
            raise ValueError(f"baseline {key} differs")
    for key in ("manifest_sha256", "image_sha256"):
        ring_measurement._digest(reference[key], key)
    if (reference["milestone_acceptance"] != "open" or reference["production_admission"] is not False
            or reference["full_roster"] is not False):
        raise ValueError("invalid baseline scope")
    if "placement" in view:
        verdicts = ring_measurement._object(reference["within_trial_limits"], {"lower", "upper"}, "baseline verdicts")
        if reference["placement"] not in ("lower", "upper") or any(passed is not True for passed in verdicts.values()):
            raise ValueError("invalid baseline trial verdicts")
        limits = ring_measurement._object(reference["trial"], set(view["trial"]), "baseline trial")
        for field, limit in limits.items():
            if field != "response_budget_ticks" or limit is not None:
                ring_measurement._number(limit, field, positive=True)
    expected = _baseline_requests(reference["requests"])
    observed = cast(list[Request], view["requests"])
    result: dict[str, Any] = {"baseline_sha256": digest_bytes(baseline), "first_difference": None}
    for index, (row, right) in enumerate(zip_longest(expected, observed), start=1):
        if row is None or right is None:
            result["first_difference"] = {"request": index, "field": "request count"}
            break
        for key, value in right.items():
            if key in {"events", "unobserved"}:
                continue
            if row.get(key) != value:
                result["first_difference"] = {"request": index, "field": key}
                return result
        events = cast(list[Event], row["events"])
        for number, (before, after) in enumerate(zip_longest(events, right["events"]), start=1):
            if before != after:
                result["first_difference"] = {"request": index, "event": number, "observed": after}
                return result
        if row["unobserved"] != right["unobserved"]:
            result["first_difference"] = {"request": index, "field": "unobserved"}
            break
    return result


def render(view: dict[str, Any]) -> str:
    lines = [f"{view['scope']} ({view['position_unit']}), roster acceptance open",
             f"  {view['world']} operations from {view['operation_source']}"]
    if "placement" in view:
        lines.append(f"  {view['placement']} image, lower and upper within trial limits")
    for request in view["requests"]:
        session = request["session"] if request["session"] is not None else "unobserved"
        lines.append(f"  {request['ring']} / session {session} / generation {request['generation']} / "
                     f"request {request['request_id']} / {request['operation'] or 'operation unknown'}")
        lines.extend(f"    {row['position']:>9}  {row['source']:<16} {row['event']}" for row in request["events"])
        if request["unobserved"]:
            lines.append(f"    unobserved: {', '.join(request['unobserved'])}")
    if "comparison" in view:
        diff = view["comparison"]["first_difference"]
        if diff is None:
            lines.append("ok observations match")
        else:
            field = diff["field"] if "field" in diff else f"event {diff['event']}"
            lines.append(f"FAIL first difference in request #{diff['request']} at {field}")
    return "\n".join(lines)
